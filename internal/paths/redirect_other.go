//go:build !windows

package paths

import "os"

// isOtherRedirect is false off Windows: a symbolic link is the only redirect there, and it has its own check.
func isOtherRedirect(os.FileMode) bool {
	return false
}
