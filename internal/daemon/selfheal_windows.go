//go:build windows

package daemon

import (
	"os/exec"
	"syscall"
)

const winCreateNoWindow = 0x08000000

func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | winCreateNoWindow,
	}
}
