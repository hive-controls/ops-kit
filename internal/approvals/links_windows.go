//go:build windows

package approvals

import (
	"os"
	"syscall"
)

// openNoFollow is 0: Windows has no such flag; appendAudit compares the opened file with the name instead.
const openNoFollow = 0

// linkCount is how many names the open file f has.
func linkCount(f *os.File) (uint64, error) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d); err != nil {
		return 0, err
	}
	return uint64(d.NumberOfLinks), nil
}
