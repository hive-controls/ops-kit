//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package proctree

import (
	"os"

	"golang.org/x/sys/unix"
)

// fread is FREAD of <sys/fcntl.h>: TIOCFLUSH with it empties the input queue, which is what tcflush(TCIFLUSH) does.
const fread = 0x1

func discardTypedInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
