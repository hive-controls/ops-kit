//go:build windows

package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/paths/pathstest"
)

// TestRejectSymlinksJunction: a junction is refused where a symbolic link is, except as the root the caller chose.
func TestRejectSymlinksJunction(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "data")
	other := filepath.Join(base, "elsewhere")
	for _, d := range []string{root, filepath.Join(other, "inner")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	jct := filepath.Join(root, "approvals")
	if err := pathstest.MakeJunction(jct, other); err != nil {
		t.Skipf("the system refused to make a junction here: %v", err)
	}
	// Go must report it as the irregular kind this check relies on.
	if info, err := os.Lstat(jct); err != nil || info.Mode()&os.ModeIrregular == 0 || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("junction Lstat mode = %v, %v; want irregular and not a symlink", info, err)
	}
	rootJct := filepath.Join(base, "moved")
	if err := pathstest.MakeJunction(rootJct, root); err != nil {
		t.Skipf("the system refused to make a second junction here: %v", err)
	}
	const want = "it is a junction or other redirect, not a plain folder"
	cases := []struct {
		name         string
		root, target string
		strict       string // error wanted from RejectSymlinks; empty: none
	}{
		{"junction as the target", root, jct, want},
		{"junction as a middle component", root, filepath.Join(jct, "inner", "x.json"), want},
		{"junction below the target tail", root, filepath.Join(jct, "missing", "x.json"), want},
		{"junction as the root", rootJct, filepath.Join(rootJct, "plain.txt"), ""},
		{"plain sibling", root, filepath.Join(root, "other", "x.json"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := RejectSymlinks(c.root, c.target)
			switch {
			case c.strict == "" && err != nil:
				t.Errorf("RejectSymlinks: unexpected error: %v", err)
			case c.strict != "" && (err == nil || !strings.Contains(err.Error(), c.strict) || !strings.Contains(err.Error(), jct)):
				t.Errorf("RejectSymlinks: error %v, want one naming %s and saying %q", err, jct, c.strict)
			}
			if err := RejectSymlinksOnly(c.root, c.target); err != nil {
				t.Errorf("RejectSymlinksOnly refused a junction: %v", err)
			}
		})
	}
}
