//go:build !unix && !windows

package proctree

import (
	"errors"
	"os"
)

func terminalColumns(*os.File) (int, bool) { return 0, false }

func enableTerminalColours(*os.File) (func(), error) {
	return nil, errors.New("this system's terminals are not known to take colour codes")
}
