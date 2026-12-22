//go:build darwin

package proctree_test

import (
	"bytes"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

// openPty opens a pseudo-terminal the macOS way: /dev/ptmx, then grant and unlock its terminal side and read that
// side's name (TIOCPTYGNAME fills a 128-byte buffer, which x/sys has no wrapper for, hence the raw ioctl).
func openPty(t *testing.T) (ptmx, term *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pseudo-terminal: %v", err) // every supported macOS has one: no pty is a failure, not a pass
	}
	t.Cleanup(func() { ptmx.Close() })
	fd := int(ptmx.Fd())
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		t.Fatal(errno)
	}
	end := bytes.IndexByte(name[:], 0)
	if end < 0 {
		t.Fatalf("the terminal side's name fills the buffer with no end: %q", name[:])
	}
	path := string(name[:end])
	term, err = os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { term.Close() })
	return ptmx, term
}

// readable waits at most ms milliseconds for f to have something to read: in canonical mode, a finished line. A poll
// a signal interrupts is made again; any other poll error fails the test, so it never reads as "nothing there".
func readable(t *testing.T, f *os.File, ms int) bool {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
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

// On a terminal, what was typed and not read yet is dropped, a finished line and an unfinished one alike, and what
// is typed after is read: a pseudo-terminal gets a line and half a line typed ahead, they are dropped, and an Enter
// typed next is what a read returns.
func TestDiscardTypedInputEmptiesATerminal(t *testing.T) {
	ptmx, term := openPty(t)
	if _, err := ptmx.Write([]byte("ab12cd34\npartial")); err != nil {
		t.Fatal(err)
	}
	if !readable(t, term, 10_000) {
		t.Fatal("the line typed ahead never reached the terminal")
	}
	if err := proctree.DiscardTypedInput(term); err != nil {
		t.Fatal(err)
	}
	if readable(t, term, 0) {
		t.Fatal("the line typed ahead is still there")
	}
	if _, err := ptmx.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	if !readable(t, term, 10_000) {
		t.Fatal("the Enter typed after never reached the terminal")
	}
	b := make([]byte, 32)
	if got, err := term.Read(b); err != nil || string(b[:got]) != "\n" {
		t.Fatalf("read %q %v, want the Enter alone (the unfinished line dropped too)", b[:got], err)
	}
}

// Only the input side is emptied: what the terminal side wrote is still there for the other end to read.
func TestDiscardTypedInputLeavesTheOutput(t *testing.T) {
	ptmx, term := openPty(t)
	if _, err := term.Write([]byte("shown\n")); err != nil {
		t.Fatal(err)
	}
	if !readable(t, ptmx, 10_000) {
		t.Fatal("what the terminal side wrote never reached the other end")
	}
	if err := proctree.DiscardTypedInput(term); err != nil {
		t.Fatal(err)
	}
	if !readable(t, ptmx, 0) {
		t.Fatal("dropping the typed-ahead input emptied the output as well")
	}
	b := make([]byte, 32)
	if got, err := ptmx.Read(b); err != nil || !bytes.HasPrefix(b[:got], []byte("shown")) {
		t.Fatalf("read %q %v, want what was written", b[:got], err)
	}
}
