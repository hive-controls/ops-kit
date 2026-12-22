//go:build linux

package proctree

import (
	"os"

	"golang.org/x/sys/unix"
)

func discardTypedInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
