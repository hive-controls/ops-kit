//go:build windows

package paths

import "os"

// isOtherRedirect reports whether mode is an entry that may lead somewhere else without being a symbolic link.
// Measured with os.Lstat on Go 1.27.1: a junction reads as ModeIrregular without ModeSymlink and without ModeDir.
// A volume mount point has the same reparse tag and is expected to read the same; it was not measured. Any other
// entry the standard library reports as irregular is refused too, on purpose: the guard cannot tell where it
// leads. A cloud-sync placeholder was not measured (the ones looked at showed no reparse attribute).
func isOtherRedirect(mode os.FileMode) bool {
	return mode&os.ModeIrregular != 0
}
