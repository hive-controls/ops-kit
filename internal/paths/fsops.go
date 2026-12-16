package paths

import (
	"io/fs"
	"os"
	"path/filepath"
)

// fsOps is every way the resolver touches the machine. The Canonicalizer makes no other system call, so a test
// that replaces these sees (and counts) all of its file-system and network exposure.
//
// Paths are passed slash-separated, as the resolver holds them, with a leading //?/ for a Windows verbatim path.
type fsOps struct {
	lstat    func(p string) (fs.FileInfo, error)
	readlink func(p string) (string, error)
	// longName returns the long form of an existing Windows path (GetLongPathName); only called on Windows.
	longName func(p string) (string, error)
	// remoteDrive reports whether a Windows drive ("c:") is a network drive (GetDriveType); never looks up a file.
	remoteDrive func(drive string) bool
	// mounts returns the network and FUSE mount points, read once from the system's mount table without waiting
	// on any mount. An error means the table could not be read, so no path can be shown local.
	mounts func() ([]mountEntry, error)
}

func nativeLstat(p string) (fs.FileInfo, error) { return os.Lstat(filepath.FromSlash(p)) }
func nativeReadlink(p string) (string, error)   { return os.Readlink(filepath.FromSlash(p)) }
