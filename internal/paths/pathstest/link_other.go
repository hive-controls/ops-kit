//go:build !windows

package pathstest

import "os"

// MakeDirLink makes link a redirect to the folder target: a symbolic link outside Windows.
func MakeDirLink(link, target string) error { return os.Symlink(target, link) }
