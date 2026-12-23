package paths

import (
	"io/fs"
	"time"
)

// hostFS is the file system NewCanonicalizer's Canonicalizers look at, given the Canonicalizer's deadline: the running
// system's. Only StallLookupsForTest replaces it.
var hostFS = func(deadline time.Time) fsOps { return nativeFS() }

// StallLookupsForTest is a test seam: the opskit binary never calls it (cmd/opskit checks that no non-test code does).
// Until restore, every lookup a Canonicalizer from NewCanonicalizer makes takes stall, on a clock of the test's rather
// than the wall clock. A lookup made with less than stall left before its Canonicalizer's deadline outlives that
// deadline: the call gives up at once (ReasonDeadline) and the lookup stays blocked until restore. Any other lookup is
// answered at once. So a test proves which time limit a check was given by what it did, without waiting on the
// clock. seen, when set, is told every lookup, from any goroutine: its path (the drive for a drive's type, "" for the
// mount table) and whether it outlived its deadline.
//
// restore releases the blocked lookups and returns once each one abandoned since the call has finished, so the next
// test starts with none stuck. No other test may run in parallel with one that uses it.
func StallLookupsForTest(stall time.Duration, seen func(path string, late bool)) (restore func()) {
	release := make(chan struct{})
	prevFS, prevTimer := hostFS, deadlineTimer
	stuckBefore := stuckLookups.Load()
	hostFS = func(deadline time.Time) fsOps {
		ops := prevFS(deadline)
		look := func(p string) {
			late := !deadline.IsZero() && time.Until(deadline) < stall
			if seen != nil {
				seen(p, late)
			}
			if late {
				<-release
			}
		}
		out := fsOps{
			lstat:    func(p string) (fs.FileInfo, error) { look(p); return ops.lstat(p) },
			readlink: func(p string) (string, error) { look(p); return ops.readlink(p) },
		}
		if ops.longName != nil {
			out.longName = func(p string) (string, error) { look(p); return ops.longName(p) }
		}
		if ops.remoteDrive != nil {
			out.remoteDrive = func(drive string) bool { look(drive); return ops.remoteDrive(drive) }
		}
		if ops.mounts != nil {
			out.mounts = func() ([]mountEntry, error) { look(""); return ops.mounts() }
		}
		return out
	}
	deadlineTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		if d < stall {
			fired := make(chan time.Time, 1)
			fired <- time.Time{}
			return fired, func() bool { return true }
		}
		return prevTimer(d)
	}
	return func() {
		close(release)
		hostFS, deadlineTimer = prevFS, prevTimer
		for stuckLookups.Load() > stuckBefore {
			time.Sleep(time.Millisecond) // the released lookups finish; no limit of its own, as nothing else holds them
		}
	}
}
