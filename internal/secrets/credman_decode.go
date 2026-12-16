package secrets

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// decodeCredmanBlob decodes a Windows CREDENTIALW blob (typically UTF-16LE with optional
// trailing NULs) into UTF-8 bytes without invoking PowerShell.
func decodeCredmanBlob(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	if len(raw)%2 != 0 {
		return bytes.TrimRight(raw, "\x00")
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	decoded := strings.TrimRight(string(utf16.Decode(u16)), "\x00")
	return []byte(decoded)
}
