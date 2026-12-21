//go:build unix

package approvals

import (
	"errors"
	"os"
	"syscall"
)

// openNoFollow makes an open fail on a symbolic link at the name.
const openNoFollow = syscall.O_NOFOLLOW

// linkCount is how many names the open file f has.
func linkCount(f *os.File) (uint64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("the file's link count cannot be read")
	}
	return uint64(st.Nlink), nil // Nlink is uint16 on some systems
}
