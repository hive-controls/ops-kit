package approvals

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hive-controls/ops-kit/internal/filelock"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// The one state machine of a request on this machine (ADR-0008, the flow's steps 4 and 7 to 10). Every writer of
// a record (the daemon's intake, its check of a phone's answer, its token write and its sweeps, the hook's use of
// a remote token, `opskit approvals deny`) goes through Transition, which decides with MoveAllowed whether a move
// may happen and makes it once, under the records lock, by compare-and-swap.
//
//	from      to        who                      when
//	(none)    pending   daemon intake            an inbox file passed every check again
//	(none)    denied    opskit approvals deny    before the daemon took the inbox file
//	pending   approved  daemon                   V1 to V10 passed for a phone's answer
//	pending   denied    daemon / approvals deny  the person refused on the phone, or at this machine
//	pending   expired   daemon                   the machine's clock passed the expiry; or the request was dropped
//	pending   rejected  daemon                   a check of the answer failed (Check names it)
//	approved  applied   daemon                   the remote token is written (or, for a test, nothing to write)
//	approved  rejected  daemon                   the check again under the trust lock failed (a revoke won), or expiry
//	applied   consumed  hook                     the identical retry used the token (once)
//	applied   expired   daemon                   the token lapsed unused
//
// denied, consumed, expired and rejected are final; nothing returns to pending.
var localMoves = map[[2]string]bool{
	{"", StatePending}:             true,
	{"", StateDenied}:              true,
	{StatePending, StateApproved}:  true,
	{StatePending, StateDenied}:    true,
	{StatePending, StateExpired}:   true,
	{StatePending, StateRejected}:  true,
	{StateApproved, StateApplied}:  true,
	{StateApproved, StateRejected}: true,
	{StateApplied, StateConsumed}:  true,
	{StateApplied, StateExpired}:   true,
}

// MoveAllowed reports whether a record may move from one state to another ("" for a record not written yet).
// It is the table above; a move to the same state is not a move.
func MoveAllowed(from, to string) bool { return localMoves[[2]string{from, to}] }

// ErrMoved is returned when the record is not in the state a step expects: another step moved it first.
var ErrMoved = errors.New("the request is not in the state this step expects (another step moved it first)")

// ErrMoveRefused is returned for a move the table does not allow.
var ErrMoveRefused = errors.New("that move of a request is not allowed")

// ErrMoveExpired is returned when a move that grants something (to approved, applied or consumed) comes at or
// after the time that ends it by this machine's clock.
var ErrMoveExpired = errors.New("the request (or its token) expired by this machine's clock")

// recordsLockName is the lock every writer of a record holds from its read to its rename: an operating-system
// lock (internal/filelock) that ends with the process, so a crash never leaves it held. It lives in the approvals
// folder, a guard folder, and is never deleted.
const recordsLockName = "records.lock"

// recordsLockWait bounds how long the daemon and the terminal commands wait for the records lock.
var recordsLockWait = 2 * time.Second

// HookLockWait bounds how long the hook waits for the records lock, on its offer and on the spend of an approval at
// the retry (review M6): far below the shortest hook timeout (hooks.timeout_seconds, at least 1 s), so a lock held
// by another process makes the hook deny in time, never outlive the harness's wait. A call denied so keeps its
// approval: the record stays applied, and the next retry may use it.
const HookLockWait = 250 * time.Millisecond

// ErrRecordsBusy is returned when another process held the records lock for the whole wait.
var ErrRecordsBusy = errors.New("the approval records are being changed by another opskit process; nothing was changed, try again")

// withRecords runs fn holding the records lock, waiting at most wait for it. The lock is let go when fn returns or
// panics.
func withRecords(dataDir string, wait time.Duration, fn func() error) error {
	release, err := lockRecords(dataDir, wait)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

func lockRecords(dataDir string, wait time.Duration) (func(), error) {
	dir := Dir(dataDir)
	if err := ensureDir(dataDir, dir); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, recordsLockName)
	if err := paths.RejectSymlinks(dataDir, p); err != nil {
		return nil, errLinkOnTheWay(recordsLockName)
	}
	deadline := recordsLockClock.now().Add(wait)
	for {
		l, err := filelock.TryLock(p)
		if err == nil {
			return func() { _ = l.Release() }, nil
		}
		if !errors.Is(err, filelock.ErrLocked) {
			return nil, fmt.Errorf("%s: cannot be locked (%v)", recordsLockName, pathErrCause(err))
		}
		if !recordsLockClock.now().Before(deadline) {
			return nil, ErrRecordsBusy
		}
		recordsLockClock.sleep(recordsLockPoll)
	}
}

// recordsLockPoll is the pause between two tries for the records lock.
const recordsLockPoll = 5 * time.Millisecond

// recordsLockClock is the clock the records lock waits by: its deadline and its pauses. It is time.Now and
// time.Sleep; a test gives it a clock of its own to add up how long a path waits for the lock, which the code
// decides, instead of timing the path on the wall clock, which the machine decides.
var recordsLockClock = struct {
	now   func() time.Time
	sleep func(time.Duration)
}{time.Now, time.Sleep}

// SetRecordsLockClock is a test seam; the opskit binary never calls it. It gives the records lock's wait the clock
// now and sleep in place of time.Now and time.Sleep, for a test outside this package that adds up how long the
// hook's whole run waits for the lock, and returns the function that puts back the clock it replaced. It changes no
// wait budget.
func SetRecordsLockClock(now func() time.Time, sleep func(time.Duration)) (restore func()) {
	prev := recordsLockClock
	recordsLockClock.now, recordsLockClock.sleep = now, sleep
	return func() { recordsLockClock = prev }
}

// grants are the states a move into must still be inside the request's (or token's) lifetime.
var grants = map[string]bool{StateApproved: true, StateApplied: true, StateConsumed: true}

// Transition moves request id from state from to state to, once, and is the only writer of a record. Under the
// records lock it reads the record (none for from ""), refuses with ErrMoved when its stored state is not from,
// refuses a move MoveAllowed does not allow, refuses a move into approved, applied or consumed at or after the
// expiry that ends it (the request's, and for consumed the token's), lets set fill in the record's fields, and
// writes it by compare-and-swap. For from "" set must fill in the whole request. from == to is no move: it
// records bookkeeping only (Reported and UploadedAt; any other field set changes is not kept).
func Transition(dataDir, id, from, to string, now time.Time, set func(*Request) error) (Record, error) {
	return transitionWait(dataDir, recordsLockWait, id, from, to, now, set)
}

// transitionWait is Transition waiting at most wait for the records lock.
func transitionWait(dataDir string, wait time.Duration, id, from, to string, now time.Time, set func(*Request) error) (Record, error) {
	var out Record
	err := withRecords(dataDir, wait, func() error {
		var err error
		out, err = transitionLocked(dataDir, id, from, to, now, set)
		return err
	})
	return out, err
}

// transitionLocked is Transition for a caller that holds the records lock.
func transitionLocked(dataDir, id, from, to string, now time.Time, set func(*Request) error) (Record, error) {
	if !ValidRequestID(id) {
		return Record{}, fmt.Errorf("%q is not a request id", id)
	}
	if from != to && !MoveAllowed(from, to) {
		return Record{}, fmt.Errorf("%w: %s to %s", ErrMoveRefused, stateName(from), to)
	}
	dir := RequestsDir(dataDir)
	if err := ensureDir(dataDir, dir); err != nil {
		return Record{}, err
	}
	cur, sha, err := readRequestFile(dataDir, filepath.Join(dir, id+".json"), false)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Record{}, err
	}
	stored := ""
	if exists {
		stored = cur.State
		if stored == "" {
			stored = StatePending
		}
	}
	if stored != from {
		return Record{}, ErrMoved
	}
	next := cur
	if set != nil {
		if err := set(&next); err != nil {
			return Record{}, err
		}
	}
	if from == to {
		keep := cur
		keep.Reported, keep.UploadedAt = next.Reported, next.UploadedAt
		next = keep
	}
	if next.RequestID != id {
		return Record{}, errors.New("the record's request id does not match the move")
	}
	if grants[to] && from != to {
		end := next.Expiry()
		if to == StateConsumed {
			if t, terr := time.Parse(time.RFC3339, next.TokenExpiresAt); terr == nil && t.Before(end) {
				end = t
			}
		}
		if end.IsZero() || !now.Before(end) {
			return Record{}, ErrMoveExpired
		}
	}
	next.State = to
	if from != to && to != StatePending && next.DecidedAt == "" {
		next.DecidedAt = now.UTC().Format(time.RFC3339)
	}
	if err := writeJSONFile(dir, id, next, sha); err != nil {
		return Record{}, recordWriteErr(err)
	}
	out, nsha, err := readRequestFile(dataDir, filepath.Join(dir, id+".json"), false)
	if err != nil {
		return Record{}, err
	}
	return Record{Request: out, sha: nsha}, nil
}

func stateName(s string) string {
	if s == "" {
		return "(no record)"
	}
	return s
}

// recordWriteErr names a record write's failure without its path.
func recordWriteErr(err error) error {
	return fmt.Errorf("a request record cannot be written (%v)", pathErrCause(err))
}
