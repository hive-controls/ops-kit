//go:build windows

package pathstest

import (
	"encoding/binary"
	"os"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// MakeJunction makes link, an empty folder, into a junction to target. It needs no administrator rights and
// starts no program: it writes the same mount point reparse data that "mklink /J" writes.
func MakeJunction(link, target string) error {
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

// MakeDirLink makes link a redirect to the folder target: a junction on Windows (no administrator rights needed).
func MakeDirLink(link, target string) error { return MakeJunction(link, target) }
