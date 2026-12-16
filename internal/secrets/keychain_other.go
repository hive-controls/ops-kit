//go:build !darwin

package secrets

import (
	"context"
	"fmt"
)

func defaultKeychainExec(_ context.Context, _, _ string) ([]byte, error) {
	return nil, fmt.Errorf("keychain: scheme only supported on macOS")
}
