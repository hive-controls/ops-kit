//go:build windows

package upgrade

import "os"

func swapBinary(stagedPath, targetPath string) error {
	return swapBinaryWindowsDance(stagedPath, targetPath, os.Rename)
}
