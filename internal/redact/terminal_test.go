package redact_test

import (
	"strings"
	"testing"
	"unicode"

	"github.com/hive-controls/ops-kit/internal/redact"
)

func TestTerminalRemovesWhatCanMoveTheCursorOrReorderText(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", "mac-1 Studio", "mac-1 Studio"},
		{"unicode text survives", "日本語 ünï", "日本語 ünï"},
		{"CSI clear and colour", "a\x1b[2J\x1b[31mred", "a [2J [31mred"},
		{"OSC title", "r\x1b]0;PWNED\x07z", "r ]0;PWNED z"},
		{"cursor up and erase", "x\x1b[1A\x1b[Ky", "x [1A [Ky"},
		{"C1 controls", "a\u009b2Jb\u0085c", "a 2Jb c"},
		{"DEL and NUL", "a\x7fb\x00c", "a b c"},
		{"bidi override and isolate", "dli\u202eob\u2066x\u2069", "dliobx"},
		{"zero width and BOM", "a\u200bb\ufeffc", "abc"},
		{"line separators", "a\u2028b\u2029c", "a b c"},
		{"newline, tab and CR in single-line mode", "a\nb\tc\rd", "a b c d"},
		{"invalid UTF-8", "a\xffb", "a b"},
		{"trimmed", "  x  ", "x"},
	}
	for _, c := range cases {
		if got := redact.Terminal(c.in, redact.TerminalOptions{}); got != c.want {
			t.Errorf("%s: %q -> %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestTerminalMultilineKeepsOnlyNewlineAndTab(t *testing.T) {
	got := redact.Terminal("l1\n\tl2\r\n\x1b[2Jl3\u202e", redact.TerminalOptions{Multiline: true})
	if got != "l1\n\tl2 \n [2Jl3" {
		t.Fatalf("got %q", got)
	}
}

func TestTerminalCapsLongFields(t *testing.T) {
	long := strings.Repeat("L", 3000)
	got := redact.Terminal(long, redact.TerminalOptions{MaxRunes: 40})
	if len([]rune(got)) != 40 {
		t.Fatalf("len = %d", len([]rune(got)))
	}
	got = redact.Terminal(long, redact.TerminalOptions{MaxRunes: 40, Ellipsis: true})
	if !strings.HasSuffix(got, "…") || len([]rune(got)) != 41 {
		t.Fatalf("ellipsis: %q", got)
	}
	if got := redact.Terminal("short", redact.TerminalOptions{MaxRunes: 40, Ellipsis: true}); got != "short" {
		t.Fatalf("no ellipsis when nothing was cut: %q", got)
	}
}

// IsTerminalSafe and Terminal agree on every rune: text is safe exactly when
// Terminal leaves the text between two letters as it is.
func TestIsTerminalSafeAgreesWithTerminalOnEveryRune(t *testing.T) {
	for _, multiline := range []bool{false, true} {
		for r := rune(0); r <= unicode.MaxRune; r++ {
			if r >= 0xD800 && r <= 0xDFFF {
				continue
			}
			s := "a" + string(r) + "b"
			unchanged := redact.Terminal(s, redact.TerminalOptions{Multiline: multiline}) == s
			if safe := redact.IsTerminalSafe(s, multiline); safe != unchanged {
				t.Fatalf("U+%04X multiline=%v: IsTerminalSafe=%v but Terminal unchanged=%v", r, multiline, safe, unchanged)
			}
		}
	}
	if redact.IsTerminalSafe("a\xffb", true) {
		t.Fatal("invalid UTF-8 is not safe")
	}
}

func TestTerminalKeepsTheTwoJoinersAndRemovesEveryOtherFormatCharacter(t *testing.T) {
	// Persian spelling needs U+200C, emoji sequences need U+200D.
	if got := redact.Terminal("می\u200cخواهم 👩\u200d💻", redact.TerminalOptions{}); got != "می\u200cخواهم 👩\u200d💻" {
		t.Fatalf("joiners were removed: %q", got)
	}
	for _, r := range []rune{'\u200b', '\u200e', '\u200f', '\u202a', '\u202e', '\u2060', '\u2066', '\u2069', '\ufeff', '\u00ad', '\u061c'} {
		if got := redact.Terminal("a"+string(r)+"b", redact.TerminalOptions{}); got != "ab" {
			t.Errorf("U+%04X survived: %q", r, got)
		}
	}
}

func TestOneLineNeverKeepsALineBreak(t *testing.T) {
	got := redact.OneLine("a\nb\r\nc\u2028d\u0085e\tf")
	if got != "a b  c d e f" {
		t.Fatalf("got %q", got)
	}
}
