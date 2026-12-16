//go:build !windows

package upgrade

import (
	"fmt"
	"os"
)

func swapBinary(stagedPath, targetPath string) error {
	if err := os.Chmod(stagedPath, 0o755); err != nil {
		return fmt.Errorf("chmod staged binary %s: %w", stagedPath, err)
	}
	if err := os.Rename(stagedPath, targetPath); err != nil {
		return fmt.Errorf("replace binary %s: %w", targetPath, err)
	}
	return nil
}
