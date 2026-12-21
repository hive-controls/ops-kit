//go:build windows

package daemon

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	modKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess        = modKernel32.NewProc("OpenProcess")
	procGetExitCodeProcess = modKernel32.NewProc("GetExitCodeProcess")
	procCloseHandle        = modKernel32.NewProc("CloseHandle")
)

const (
	errorAccessDenied              = syscall.Errno(5)
	processQueryLimitedInformation = 0x1000
	stillActive                    = 259
)

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, err := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(uint32(pid)))
	if h == 0 {
		return errors.Is(err, errorAccessDenied)
	}
	defer func() { _, _, _ = procCloseHandle.Call(h) }()

	var exitCode uint32
	r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	return r1 != 0 && exitCode == stillActive
}
