//go:build !windows

package daemon

import "context"

// FollowConsoleHost returns a cancelable copy of ctx. Only Windows starts the
// daemon through a console host; see consolehost_windows.go.
func FollowConsoleHost(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}
