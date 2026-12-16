//go:build !windows

package secrets

import (
	"context"
	"fmt"
)

func defaultCredmanExec(_ context.Context, _ string) ([]byte, error) {
	return nil, fmt.Errorf("credman: scheme only supported on Windows")
}
