//go:build windows

package proctree_test

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// The child half of TestDiscardTypedInputUnderPseudoConsole: this test binary, started again under a pseudo console
// with the variable below set. It reads one answer, waits until the key the parent types ahead last is in its
// console's input buffer, drops the typed-ahead input (unless told not to), says so and reads the next answer.
const discardChildEnv = "OPSKIT_TEST_DISCARD_CHILD"

var peekConsoleInput = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekConsoleInputW")

// keyRecord is an INPUT_RECORD holding a KEY_EVENT_RECORD, as PeekConsoleInputW fills it (20 bytes).
type keyRecord struct {
	eventType   uint16
	_           uint16
	keyDown     int32
	repeat      uint16
	virtualKey  uint16
	virtualScan uint16
	char        uint16
	controlKeys uint32
}

// holdsKey reports whether the console input buffer of h holds a key press of c.
func holdsKey(h windows.Handle, c rune) bool {
	var recs [256]keyRecord
	var n uint32
	r, _, _ := peekConsoleInput.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return false
	}
	for _, k := range recs[:n] {
		if k.eventType == 0x0001 && k.keyDown != 0 && rune(k.char) == c {
			return true
		}
	}
	return false
}

func discardChild(mode string, last rune) {
	fmt.Println("READY1")
	first, err := approvals.ReadLine(os.Stdin)
	fmt.Printf("GOT1[%q %v]\n", first, err)
	h := windows.Handle(os.Stdin.Fd())
	deadline := time.Now().Add(20 * time.Second)
	for !holdsKey(h, last) {
		if time.Now().After(deadline) {
			fmt.Println("NOAHEAD[the keys typed ahead never reached the console's input buffer]")
			os.Exit(3)
		}
		time.Sleep(5 * time.Millisecond) // a bounded wait for a condition, read again each time
	}
	if mode == "drop" {
		fmt.Printf("DROPPED[%v]\n", proctree.DiscardTypedInput(os.Stdin))
	}
	fmt.Println("ASKNOW")
	second, err := approvals.ReadLine(os.Stdin)
	fmt.Printf("GOT2[%q %v]\n", second, err)
	fmt.Println("DONE")
}

// pseudoConsoleOutput is what the child wrote, gathered as it comes; changed is signalled after each piece.
type pseudoConsoleOutput struct {
	mu      sync.Mutex
	s       strings.Builder
	changed chan struct{}
}

func (o *pseudoConsoleOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.s.String()
}

// waitFor waits at most 30 seconds for the child to write marker, each time the output grows.
func (o *pseudoConsoleOutput) waitFor(t *testing.T, marker string) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for !strings.Contains(o.String(), marker) {
		select {
		case <-o.changed:
		case <-timeout:
			t.Fatalf("the child under the pseudo console never wrote %q; it wrote:\n%s", marker, o.String())
		}
	}
}

// field is the text between key+"[" and the next "]" in the child's output.
func field(out, key string) string {
	i := strings.Index(out, key+"[")
	if i < 0 {
		return ""
	}
	rest := out[i+len(key)+1:]
	return rest[:strings.Index(rest, "]")]
}

// On a Windows console, what was typed and not read yet is dropped: a line typed while nothing reads, a second line
// typed in the same burst as an answer, half a line, and an Enter. The test binary runs itself as the child under a
// pseudo console (as Windows Terminal hosts a shell) and types through the console's input pipe; nothing from PATH
// runs. With the drop the read after it returns only the line typed after the question; without it (the control),
// the line typed ahead, which shows the child really had it buffered.
func TestDiscardTypedInputUnderPseudoConsole(t *testing.T) {
	if mode := os.Getenv(discardChildEnv); mode != "" {
		parts := strings.SplitN(mode, ":", 2)
		last := []rune(parts[1])[0]
		discardChild(parts[0], last)
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, burst, ahead string
		control            string // what the read returns without the drop
	}{
		{"a line typed while nothing reads", "first\r", "aheadline\r", "aheadline"},
		{"a second line in the same burst", "first\rsecondline\r", "", "secondline"},
		{"half a line", "first\r", "partiaq", "partiaqfresh"},
		{"an Enter", "first\r", "\r", ""},
	} {
		for _, mode := range []string{"drop", "keep"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				typedLast := c.ahead
				if typedLast == "" {
					typedLast = c.burst
				}
				last := []rune(typedLast)[len([]rune(typedLast))-1]
				t.Setenv(discardChildEnv, mode+":"+string(last))
				out := runUnderPseudoConsole(t, exe, func(write func(string), out *pseudoConsoleOutput) {
					out.waitFor(t, "READY1")
					write(c.burst)
					out.waitFor(t, "GOT1[")
					if c.ahead != "" {
						write(c.ahead)
					}
					out.waitFor(t, "ASKNOW")
					write("fresh\r")
					out.waitFor(t, "DONE")
				})
				if got := field(out, "GOT1"); got != `"first" <nil>` {
					t.Fatalf("the first answer read %s:\n%s", got, out)
				}
				want := `"fresh" <nil>`
				if mode == "keep" {
					want = fmt.Sprintf("%q <nil>", c.control)
				} else if got := field(out, "DROPPED"); got != "<nil>" {
					t.Fatalf("the drop: %s", got)
				}
				if got := field(out, "GOT2"); got != want {
					t.Fatalf("the read after the question returned %s, want %s:\n%s", got, want, out)
				}
			})
		}
	}
}

// runUnderPseudoConsole starts exe -test.run=<this test> under a new pseudo console, lets drive type into it and
// wait for what it writes, and returns all it wrote.
func runUnderPseudoConsole(t *testing.T, exe string, drive func(write func(string), out *pseudoConsoleOutput)) string {
	t.Helper()
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		t.Fatal(err)
	}
	var pc windows.Handle
	if err := windows.CreatePseudoConsole(windows.Coord{X: 200, Y: 50}, inR, outW, 0, &pc); err != nil {
		t.Skipf("no pseudo console on this Windows: %v", err)
	}
	// The pseudo console holds its own copies of the two ends it was given.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		t.Fatal(err)
	}
	defer attrs.Delete()
	// The attribute's value is the pseudo console handle itself, not a pointer to it.
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&pc)), unsafe.Sizeof(pc)); err != nil {
		t.Fatal(err)
	}
	var si windows.StartupInfoEx
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.StartupInfo.Flags = windows.STARTF_USESTDHANDLES // no handles: the child's standard handles are the console's
	si.ProcThreadAttributeList = attrs.List()
	cmdLine, err := windows.UTF16PtrFromString(windows.EscapeArg(exe) + " -test.run=^TestDiscardTypedInputUnderPseudoConsole$")
	if err != nil {
		t.Fatal(err)
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdLine, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT, nil, nil, &si.StartupInfo, &pi); err != nil {
		windows.ClosePseudoConsole(pc)
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	out := &pseudoConsoleOutput{changed: make(chan struct{}, 1)}
	read := make(chan struct{})
	go func() {
		defer close(read)
		b := make([]byte, 4096)
		for {
			var n uint32
			if err := windows.ReadFile(outR, b, &n, nil); err != nil || n == 0 {
				return
			}
			out.mu.Lock()
			out.s.Write(b[:n])
			out.mu.Unlock()
			select {
			case out.changed <- struct{}{}:
			default:
			}
		}
	}()
	defer func() {
		windows.TerminateProcess(pi.Process, 1)
		windows.ClosePseudoConsole(pc) // ends the output pipe, so the reader returns
		windows.CloseHandle(inW)
		<-read
		windows.CloseHandle(outR)
	}()
	write := func(s string) {
		var n uint32
		if err := windows.WriteFile(inW, []byte(s), &n, nil); err != nil || int(n) != len(s) {
			t.Fatalf("typing %q: %d bytes, %v", s, n, err)
		}
	}
	drive(write, out)
	if ev, err := windows.WaitForSingleObject(pi.Process, 30_000); err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("the child did not end: %v %v\n%s", ev, err, out.String())
	}
	return out.String()
}
