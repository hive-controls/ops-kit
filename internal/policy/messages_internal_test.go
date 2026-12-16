package policy

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Every block message passes through boundReason, which strips terminal escape sequences (CSI, OSC) and any
// other control or non-printable character, whatever verb built the text.
func TestBoundReasonStripsTerminalControl(t *testing.T) {
	cases := map[string]string{
		"a\x1b[2Jb":             "ab",
		"a\x1b]0;pwn\x07b":      "ab",
		"a\x1b]8;;evil\x1b\\b":  "ab",
		"a\u009b31mb":           "ab",
		"tab\there\nnew\x7f":    "tab?here?new?",
		"rtl‮over":              "rtl?over",
		"ok: plain text, é ü 字": "ok: plain text, é ü 字",
	}
	for in, want := range cases {
		if got := boundReason(in); got != want {
			t.Errorf("boundReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncateCutsOnCharacterBoundary(t *testing.T) {
	for pad := 0; pad < 4; pad++ {
		s := strings.Repeat("x", pad) + strings.Repeat("字", 600)
		got := truncate(s, maxBlockReason)
		if len(got) > maxBlockReason || !utf8.ValidString(got) {
			t.Fatalf("pad %d: len %d valid %v", pad, len(got), utf8.ValidString(got))
		}
	}
}
