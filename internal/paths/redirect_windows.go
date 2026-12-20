//go:build windows

package paths

import "os"

// isOtherRedirect reports whether mode is a path that leads somewhere else without being a symbolic link.
// Since Go 1.23 os.Lstat marks a Windows junction or volume mount point (a reparse point that names another
// place) with ModeIrregular and no ModeSymlink and no ModeDir. Reparse points that do not redirect, such as a
// cloud-sync placeholder, keep their plain mode.
func isOtherRedirect(mode os.FileMode) bool {
	return mode&os.ModeIrregular != 0
}
