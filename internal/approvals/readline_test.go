package approvals

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// A line too long to be an answer is refused, and the rest of it is dropped up to its newline: the next read gets
// exactly the next line, never the refused line's tail.
func TestReadLineDropsTheRestOfALineTooLong(t *testing.T) {
	for name, input := range map[string]string{
		"just over the limit": strings.Repeat("a", maxAnswerBytes+1) + "\nyes\n",
		"far over the limit":  strings.Repeat("a", 5000) + "\nyes\n",
		"crlf":                strings.Repeat("a", 300) + "\r\nyes\r\n",
		"crlf at the limit":   strings.Repeat("a", maxAnswerBytes) + "\r\nyes\r\n",
	} {
		r := strings.NewReader(input)
		if got, err := ReadLine(r); got != "" || !errors.Is(err, ErrAnswerTooLong) {
			t.Errorf("%s: first read %q, %v; want the answer refused as too long", name, got, err)
		}
		if got, err := ReadLine(r); got != "yes" || err != nil {
			t.Errorf("%s: next read %q, %v; want exactly yes", name, got, err)
		}
		if _, err := ReadLine(r); !errors.Is(err, io.EOF) {
			t.Errorf("%s: something is left after yes: %v", name, err)
		}
	}
	// An answer at the limit is still read, with and without \r\n.
	for _, input := range []string{strings.Repeat("a", maxAnswerBytes) + "\n", strings.Repeat("a", maxAnswerBytes-1) + "\r\n"} {
		if got, err := ReadLine(strings.NewReader(input)); err != nil || got != strings.TrimRight(input, "\r\n") {
			t.Errorf("an answer at the limit: %d bytes, %v", len(got), err)
		}
	}
}

// A line too long with no newline ends cleanly: refused, and nothing is left to read.
func TestReadLineTooLongWithoutANewline(t *testing.T) {
	r := strings.NewReader(strings.Repeat("a", 1000))
	if got, err := ReadLine(r); got != "" || !errors.Is(err, ErrAnswerTooLong) {
		t.Fatalf("read %q, %v", got, err)
	}
	if r.Len() != 0 {
		t.Fatalf("%d bytes were left unread", r.Len())
	}
	if _, err := ReadLine(r); !errors.Is(err, io.EOF) {
		t.Fatalf("after the refused line: %v", err)
	}
}

// endless gives the byte 'a' with no newline, and counts how many it gave. It ends only far past the bound, so a
// drop without a bound shows up as a wrong count rather than as a test that never ends.
type endless struct{ given int }

func (e *endless) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if e.given >= 4*maxDropReads {
		return 0, io.EOF
	}
	b[0] = 'a'
	e.given++
	return 1, nil
}

// Input without a newline and without an end does not hang the reader: it drops at most maxDropReads bytes after
// the answer's limit, then refuses the answer.
func TestReadLineDropIsBounded(t *testing.T) {
	e := &endless{}
	if got, err := ReadLine(e); got != "" || !errors.Is(err, ErrAnswerTooLong) {
		t.Fatalf("read %q, %v", got, err)
	}
	if want := maxAnswerBytes + 1 + maxDropReads; e.given != want {
		t.Fatalf("read %d bytes, want %d", e.given, want)
	}
}
