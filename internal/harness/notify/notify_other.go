//go:build !darwin && !linux && !windows

package notify

import (
	"context"
	"fmt"
	"runtime"
)

func platformAvailable(_ func(string) (string, error)) bool {
	return false
}

func platformNotify(_ context.Context, _ ExecFunc, _, _ string) error {
	return fmt.Errorf("notify: desktop notifications not supported on %s", runtime.GOOS)
}
