//go:build windows

package paths

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// shortName returns the 8.3 short name Windows reports for an existing path, or "" when the volume keeps none.
func shortName(t *testing.T, p string) string {
	t.Helper()
	in, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := syscall.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	s := syscall.UTF16ToString(buf[:n])
	if strings.EqualFold(s, p) {
		return ""
	}
	return s
}

// A component spelled as its 8.3 short name resolves to the long name, so a short name cannot hide a secret file's
// real name; the expansion is one counted lookup.
func TestNativeShortNameExpansion(t *testing.T) {
	base := resolvedTempDir(t)
	long := filepath.Join(base, "a-directory-with-a-long-name")
	if err := os.MkdirAll(long, 0o700); err != nil {
		t.Fatal(err)
	}
	short := shortName(t, long)
	if short == "" || !strings.Contains(filepath.Base(short), "~") {
		t.Skip("this volume keeps no 8.3 short names")
	}
	c := NewCanonicalizer(Options{MaxLookups: 1000})
	got := c.Canonicalize(filepath.Join(short, "missing.txt"))
	want := strings.ToLower(filepath.ToSlash(filepath.Join(long, "missing.txt")))
	if !got.Understood() || got.Path != want {
		t.Fatalf("Canonicalize(%q) = %+v, want %q", filepath.Join(short, "missing.txt"), got, want)
	}
}

// The system's drive table says the temp drive is not a network drive, and asking costs no file lookup.
func TestNativeDriveTypeOfLocalDrive(t *testing.T) {
	vol := filepath.VolumeName(resolvedTempDir(t))
	if winRemoteDrive(vol) {
		t.Skipf("the temp drive %s is a network drive here", vol)
	}
	if got := NewCanonicalizer(Options{Cwd: vol + `\`}).Canonicalize(`x`); !got.Understood() {
		t.Fatalf("got %+v", got)
	}
}

// A UNC path and a link to one come back at once, on the real system, with no network access.
func TestNativeUNCIsRefusedFast(t *testing.T) {
	start := time.Now()
	c := NewCanonicalizer(Options{Cwd: `C:\`, Deadline: time.Now().Add(5 * time.Second)})
	for _, in := range []string{`\\example-host.invalid\share\x`, `//example-host.invalid/share/x`, `\\?\UNC\example-host.invalid\share\x`} {
		if got := c.Canonicalize(in); got.Reason != ReasonNetwork {
			t.Errorf("Canonicalize(%q) = %+v, want network", in, got)
		}
	}
	if lookupsOf(c) != 0 {
		t.Errorf("made %d lookups for UNC paths", lookupsOf(c))
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("took %v", d)
	}
}
