//go:build windows

package paths

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// makeJunction makes link, an empty folder, into a junction to target. It needs no administrator rights and
// starts no program: it writes the same mount point reparse data that "mklink /J" writes.
func makeJunction(link, target string) error {
	if err := os.Mkdir(link, 0o755); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		os.Remove(link)
		return err
	}
	defer windows.CloseHandle(h)
	sub := utf16.Encode([]rune(`\??\` + target))
	printName := utf16.Encode([]rune(target))
	pathBytes := (len(sub) + 1 + len(printName) + 1) * 2
	buf := make([]byte, 8+8+pathBytes)
	binary.LittleEndian.PutUint32(buf[0:], windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(buf[4:], uint16(8+pathBytes))
	binary.LittleEndian.PutUint16(buf[8:], 0)                       // substitute name offset
	binary.LittleEndian.PutUint16(buf[10:], uint16(len(sub)*2))     // substitute name length
	binary.LittleEndian.PutUint16(buf[12:], uint16((len(sub)+1)*2)) // print name offset
	binary.LittleEndian.PutUint16(buf[14:], uint16(len(printName)*2))
	at := 16
	for _, u := range sub {
		binary.LittleEndian.PutUint16(buf[at:], u)
		at += 2
	}
	at += 2
	for _, u := range printName {
		binary.LittleEndian.PutUint16(buf[at:], u)
		at += 2
	}
	var n uint32
	err = windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
	if err != nil {
		os.Remove(link)
	}
	return err
}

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
	if err := makeJunction(jct, other); err != nil {
		t.Skipf("the system refused to make a junction here: %v", err)
	}
	// Go must report it as the irregular kind this check relies on.
	if info, err := os.Lstat(jct); err != nil || info.Mode()&os.ModeIrregular == 0 || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("junction Lstat mode = %v, %v; want irregular and not a symlink", info, err)
	}
	rootJct := filepath.Join(base, "moved")
	if err := makeJunction(rootJct, root); err != nil {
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
