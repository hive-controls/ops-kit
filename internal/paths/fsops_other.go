//go:build !windows && !linux && !darwin

package paths

import "errors"

// On a system whose mount table this package does not read, no path can be shown to be on a local file system,
// so the resolver looks nothing up: every path it would look up is not understood.
func nativeFS() fsOps {
	return fsOps{
		lstat:    nativeLstat,
		readlink: nativeReadlink,
		mounts:   func() ([]mountEntry, error) { return nil, errors.New("mount table not readable on this system") },
	}
}
