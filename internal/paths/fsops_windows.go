//go:build windows

package paths

import (
	"strings"

	"golang.org/x/sys/windows"
)

func nativeFS() fsOps {
	return fsOps{
		lstat:       nativeLstat,
		readlink:    nativeReadlink,
		longName:    winLongName,
		remoteDrive: winRemoteDrive,
		mounts:      func() ([]mountEntry, error) { return nil, nil },
	}
}

// winLongName expands the 8.3 short names of p with one GetLongPathName call (a lookup on the volume).
func winLongName(p string) (string, error) {
	native := strings.ReplaceAll(p, "/", `\`)
	in, err := windows.UTF16PtrFromString(native)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if int(n) > len(buf) {
		buf = make([]uint16, n)
		if n, err = windows.GetLongPathName(in, &buf[0], uint32(len(buf))); err != nil {
			return "", err
		}
	}
	return strings.ReplaceAll(windows.UTF16ToString(buf[:n]), `\`, "/"), nil
}

// winRemoteDrive asks the system for the type of drive ("c:"). GetDriveType reads the drive table; it does not
// open anything on the drive, so it does not wait on a network share.
func winRemoteDrive(drive string) bool {
	root, err := windows.UTF16PtrFromString(drive + `\`)
	if err != nil {
		return true
	}
	return windows.GetDriveType(root) == windows.DRIVE_REMOTE
}
