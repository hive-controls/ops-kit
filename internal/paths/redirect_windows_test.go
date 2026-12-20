//go:build windows

package paths

import (
	"os"
	"testing"
)

// TestIsOtherRedirect pins the direction of the check: an irregular entry is refused, a plain folder or file is not.
func TestIsOtherRedirect(t *testing.T) {
	cases := []struct {
		name string
		mode os.FileMode
		want bool
	}{
		{"irregular entry (junction)", os.ModeIrregular | 0o666, true},
		{"plain directory", os.ModeDir | 0o777, false},
		{"plain file", 0o666, false},
	}
	for _, c := range cases {
		if got := isOtherRedirect(c.mode); got != c.want {
			t.Errorf("%s: isOtherRedirect(%v) = %v, want %v", c.name, c.mode, got, c.want)
		}
	}
}
