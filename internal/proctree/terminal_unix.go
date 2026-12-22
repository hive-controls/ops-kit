//go:build unix

package proctree

import (
	"os"

	"golang.org/x/sys/unix"
)

func terminalColumns(f *os.File) (int, bool) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	return int(ws.Col), true
}

func enableTerminalColours(*os.File) (func(), error) { return func() {}, nil }
