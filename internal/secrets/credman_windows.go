//go:build windows

package secrets

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const credTypeGeneric = 1

var (
	advapi32DLL  = syscall.NewLazyDLL("advapi32.dll")
	procCredRead = advapi32DLL.NewProc("CredReadW")
	procCredFree = advapi32DLL.NewProc("CredFree")
)

type credFileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

type winCredentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        credFileTime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func defaultCredmanExec(ctx context.Context, target string) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil, fmt.Errorf("credman lookup failed: empty target")
	}
	targetPtr, err := syscall.UTF16PtrFromString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("credman target %s: %w", trimmed, err)
	}

	var cred *winCredentialW
	r1, _, callErr := procCredRead.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if r1 == 0 || cred == nil {
		return nil, fmt.Errorf("credman lookup failed for target %s: %w", trimmed, callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))

	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return nil, fmt.Errorf("credman lookup failed for target %s: empty credential blob", trimmed)
	}

	raw := make([]byte, int(cred.CredentialBlobSize))
	copy(raw, unsafe.Slice(cred.CredentialBlob, int(cred.CredentialBlobSize)))
	out := decodeCredmanBlob(raw)
	if len(out) == 0 {
		return nil, fmt.Errorf("credman lookup failed for target %s: empty credential blob", trimmed)
	}
	return out, nil
}
