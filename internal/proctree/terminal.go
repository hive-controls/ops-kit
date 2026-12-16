package proctree

import (
	"os"

	"github.com/mattn/go-isatty"
)

// IsTerminal reports whether f is an interactive terminal a person types into: a console or terminal device
// (GetConsoleMode on Windows, a termios ioctl elsewhere), or the pty pipe of a Cygwin or MSYS terminal such as
// Git Bash's mintty. The null device, files and pipes are not terminals, although the null device is a character
// device.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// HumanTerminalAdvice tells a person refused by a human-only command where to run it. A terminal built into an
// agent app runs under that app, so it is refused like the agent itself.
const HumanTerminalAdvice = "A person must run it in a terminal that no agent app started, such as Windows Terminal, Terminal.app or a Linux terminal emulator; a terminal inside an agent app such as T3 Code is refused."
