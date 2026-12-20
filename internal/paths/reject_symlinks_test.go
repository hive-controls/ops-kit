package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRejectSymlinks: a plain folder and file pass; a symbolic link on the way, or as the root, is refused.
func TestRejectSymlinks(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "data")
	for _, d := range []string{"data/plain/sub", "elsewhere"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "plain", "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	linked := true
	if err := os.Symlink(filepath.Join(root, "plain"), filepath.Join(root, "link")); err != nil {
		linked = false
		t.Logf("symbolic links cannot be made here, so those cases are skipped: %v", err)
	}
	if linked {
		if err := os.Symlink(root, filepath.Join(base, "rootlink")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(base, "elsewhere"), filepath.Join(root, "outward")); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name          string
		root, target  string
		needLink      bool
		wantErrSubstr string // empty: no error
	}{
		{name: "root only", root: root, target: root},
		{name: "plain folder", root: root, target: filepath.Join(root, "plain", "sub")},
		{name: "plain file", root: root, target: filepath.Join(root, "plain", "file.txt")},
		{name: "missing tail", root: root, target: filepath.Join(root, "plain", "new", "deeper.txt")},
		{name: "symlink component", root: root, target: filepath.Join(root, "link", "x"), needLink: true, wantErrSubstr: "refusing symlink path component"},
		{name: "symlink target", root: root, target: filepath.Join(root, "link"), needLink: true, wantErrSubstr: "refusing symlink path component"},
		{name: "symlink out of the root", root: root, target: filepath.Join(root, "outward", "x"), needLink: true, wantErrSubstr: "escapes root"},
		{name: "symlink root", root: filepath.Join(base, "rootlink"), target: filepath.Join(base, "rootlink", "plain"), needLink: true, wantErrSubstr: "refusing symlink root"},
		{name: "escapes root", root: root, target: filepath.Join(base, "elsewhere"), wantErrSubstr: "escapes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.needLink && !linked {
				t.Skip("symbolic links cannot be made here")
			}
			for fn, f := range map[string]func(string, string) error{"RejectSymlinks": RejectSymlinks, "RejectSymlinksOnly": RejectSymlinksOnly} {
				err := f(c.root, c.target)
				switch {
				case c.wantErrSubstr == "" && err != nil:
					t.Errorf("%s: unexpected error: %v", fn, err)
				case c.wantErrSubstr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSubstr)):
					t.Errorf("%s: error %v, want one containing %q", fn, err, c.wantErrSubstr)
				}
			}
		})
	}
}
