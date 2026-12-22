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

// TerminalColumns is the width in columns of the terminal f writes to: the console window on Windows, the
// terminal's window size elsewhere. It reports false when f is not such a terminal or its width cannot be read,
// for instance the pty pipe of a Cygwin or MSYS terminal.
func TerminalColumns(f *os.File) (int, bool) {
	if f == nil {
		return 0, false
	}
	n, ok := terminalColumns(f)
	return n, ok && n > 0
}

// EnableTerminalColours makes sure the terminal f writes to acts on colour escape codes. On Windows it switches on
// the console's virtual terminal processing when it is off, and restore puts the console's mode back as it was;
// elsewhere a terminal acts on them already and restore does nothing. An error means the codes would show as text.
func EnableTerminalColours(f *os.File) (restore func(), err error) {
	if f == nil {
		return nil, os.ErrInvalid
	}
	return enableTerminalColours(f)
}

// DiscardTypedInput drops what was typed on the terminal f reads from and not read yet, so the next prompt reads
// only what a person types once it is shown, as a password prompt does. On Windows it empties the console's input
// buffer; on Linux, macOS and the BSDs it empties the terminal's input queue (tcflush with TCIFLUSH). An error
// means nothing was dropped: f is not a terminal this system can empty, such as the pty pipe of a Cygwin or MSYS
// terminal, and a caller cannot then tell an answer typed ahead from one typed after its prompt.
func DiscardTypedInput(f *os.File) error {
	if f == nil {
		return os.ErrInvalid
	}
	return discardTypedInput(f)
}
