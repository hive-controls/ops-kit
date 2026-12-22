//go:build linux

package proctree_test

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

// On a terminal, what was typed and not read yet is dropped, and what is typed after is read: a pseudo-terminal
// gets two lines typed ahead, they are dropped, and an Enter typed next is what a read returns.
func TestDiscardTypedInputEmptiesATerminal(t *testing.T) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pseudo-terminal: %v", err) // the supported Linux machines and CI have one: no pty is a failure, not a pass
	}
	defer ptmx.Close()
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	term, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	readable := func(ms int) bool { // a poll a signal interrupts is made again; any other error fails the test
		t.Helper()
		fds := []unix.PollFd{{Fd: int32(term.Fd()), Events: unix.POLLIN}}
		for {
			got, err := unix.Poll(fds, ms)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				t.Fatalf("poll: %v", err)
			}
			return got == 1
		}
	}
	if _, err := ptmx.Write([]byte("ab12cd34\n\n")); err != nil {
		t.Fatal(err)
	}
	if !readable(10_000) {
		t.Fatal("the lines typed ahead never reached the terminal")
	}
	if err := proctree.DiscardTypedInput(term); err != nil {
		t.Fatal(err)
	}
	if readable(0) {
		t.Fatal("the lines typed ahead are still there")
	}
	if _, err := ptmx.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	if !readable(10_000) {
		t.Fatal("the Enter typed after never reached the terminal")
	}
	b := make([]byte, 16)
	if got, err := term.Read(b); err != nil || string(b[:got]) != "\n" {
		t.Fatalf("read %q %v, want the Enter alone", b[:got], err)
	}
}
