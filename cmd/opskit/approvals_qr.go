package main

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/qr"
)

// The colours a link's QR code is drawn in: the foreground black and the background white, as indexes 16 and 231 of
// the 256-colour cube, which colour themes do not remap as they do the first 16. A code must be dark modules on a
// light ground, and most terminals are light text on a dark ground; with both colours set the code reads the same on
// a dark and a light theme.
const (
	qrColoursOn  = "\x1b[38;5;16;48;5;231m"
	qrColoursOff = "\x1b[0m"
)

// linkCode shows the enrolment link as a QR code on the terminal the prompts go to, so a phone's camera opens the
// page. The zero linkCode shows nothing: the output is not a terminal (piped or redirected), or --no-qr was given.
type linkCode struct {
	w io.Writer // the terminal itself, not its terminalSafe wrapper: the code is drawn by qr from the link alone
	// open readies the terminal for a code width columns wide. A non-empty why means the code is not drawn, and
	// why says so; otherwise restore undoes what open changed, once the code is drawn.
	open func(width int) (restore func(), why string)
}

// linkCodeOn is the linkCode of the stream the enrolment prompts are written to: a code only when that stream is a
// terminal.
func linkCodeOn(stderr io.Writer) linkCode {
	tw, ok := stderr.(terminalWriter)
	if !ok {
		return linkCode{}
	}
	f, ok := tw.w.(*os.File)
	if !ok || !proctree.IsTerminal(f) {
		return linkCode{}
	}
	return linkCode{w: f, open: func(width int) (func(), string) {
		if why := colourRefusal(os.Getenv, runtime.GOOS); why != "" {
			return nil, why
		}
		cols, ok := proctree.TerminalColumns(f)
		if why := widthRefusal(cols, ok, width); why != "" {
			return nil, why
		}
		restore, err := proctree.EnableTerminalColours(f)
		if err != nil {
			return nil, "this console does not take colour codes, which the code needs to show dark on light"
		}
		return restore, ""
	}}
}

// colourRefusal says why the terminal is not given a code, from the environment: NO_COLOR asks for no colours,
// and outside Windows a terminal that names no type or the dumb one may not show them.
func colourRefusal(getenv func(string) string, goos string) string {
	if getenv("NO_COLOR") != "" {
		return "NO_COLOR is set, and the code needs colours to show dark on light"
	}
	if goos != "windows" {
		if t := getenv("TERM"); t == "" || t == "dumb" {
			return "this terminal (TERM=" + t + ") may not show colours, which the code needs to show dark on light"
		}
	}
	return ""
}

// widthRefusal says why a code width columns wide is not drawn on a terminal cols wide: its width cannot be read,
// or it is too narrow. The code needs one column more than its width, so that no line ends in the last column,
// where some consoles wrap at once.
func widthRefusal(cols int, ok bool, width int) string {
	switch {
	case !ok:
		return "the terminal's width cannot be read"
	case cols <= width:
		return fmt.Sprintf("the terminal is %d columns wide and the code needs %d; widen it and run the command again", cols, width+1)
	}
	return ""
}

// show draws link as a QR code, or, when it cannot be drawn whole, one line that says why. The link itself is
// always printed as text, before this.
func (c linkCode) show(link string) {
	if c.w == nil || c.open == nil {
		return
	}
	code, err := qr.Encode([]byte(link))
	if err != nil {
		fmt.Fprintln(c.w, "  (no QR code: the link is too long for one; open the link above)")
		return
	}
	restore, why := c.open(code.Width())
	if why != "" {
		fmt.Fprintf(c.w, "  (no QR code: %s; open the link above)\n", why)
		return
	}
	if restore != nil {
		defer restore()
	}
	for _, line := range code.Lines(qrColoursOn, qrColoursOff) {
		fmt.Fprintln(c.w, line)
	}
}
