//go:build windows

package daemon

import (
	"context"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

// FollowConsoleHost returns a context that also ends when the console host that
// started this process exits. The Windows login task starts the daemon through
// `conhost.exe --headless`, so the daemon has a console with no window. Task
// Scheduler stops the task (`schtasks /End`, used by `opskit daemon restart` and
// `uninstall`) by ending that console host only; the daemon must then stop too,
// or it would keep running and keep the lock. When the parent process is not the
// console host, the returned context ends only with ctx. Call the returned cancel
// function when done.
func FollowConsoleHost(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	host, gone := openConsoleHostParent()
	if gone {
		cancel()
		return ctx, cancel
	}
	if host == 0 {
		return ctx, cancel
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(host)
		return ctx, cancel
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ev, err := windows.WaitForMultipleObjects([]windows.Handle{host, stop}, false, windows.INFINITE)
		if err == nil && ev == windows.WAIT_OBJECT_0 {
			cancel()
		}
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			cancel()
			_ = windows.SetEvent(stop)
			<-done
			_ = windows.CloseHandle(stop)
			_ = windows.CloseHandle(host)
		})
	}
}

// openConsoleHostParent opens the parent process when it is conhost.exe. gone is
// true when the parent was the console host but has already exited (its process
// id now names a process started after this one).
func openConsoleHostParent() (host windows.Handle, gone bool) {
	chain, err := proctree.InspectAncestry()
	if err != nil || len(chain) < 2 || proctree.NormalizeProcName(chain[1].Name) != "conhost" {
		return 0, false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(chain[1].PID))
	if err != nil {
		// ERROR_INVALID_PARAMETER: the parent exited between the snapshot and the
		// open. Any other error leaves the daemon running, as before this existed.
		return 0, err == windows.ERROR_INVALID_PARAMETER
	}
	if !startedBefore(h, windows.CurrentProcess()) {
		_ = windows.CloseHandle(h)
		return 0, true
	}
	return h, false
}

// startedBefore reports whether process a was created no later than process b.
func startedBefore(a, b windows.Handle) bool {
	var aCreated, bCreated, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(a, &aCreated, &exit, &kernel, &user) != nil {
		return false
	}
	if windows.GetProcessTimes(b, &bCreated, &exit, &kernel, &user) != nil {
		return true
	}
	return aCreated.Nanoseconds() <= bCreated.Nanoseconds()
}
