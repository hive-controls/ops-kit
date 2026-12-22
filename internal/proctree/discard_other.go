//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package proctree

import (
	"errors"
	"os"
)

func discardTypedInput(*os.File) error {
	return errors.New("this system's terminals are not known to drop typed-ahead input")
}
