//go:build windows

package proctree

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

func inspectAncestry(startPID int) ([]Ancestor, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	byPID := make(map[int]Ancestor)
	for {
		pid := int(pe.ProcessID)
		ppid := int(pe.ParentProcessID)
		if pid > 0 {
			byPID[pid] = Ancestor{
				PID:  pid,
				PPID: ppid,
				Name: windows.UTF16ToString(pe.ExeFile[:]),
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	var chain []Ancestor
	seen := map[int]bool{}
	cur := startPID
	for depth := 0; cur > 0 && depth < 64 && !seen[cur]; depth++ {
		seen[cur] = true
		anc, ok := byPID[cur]
		if !ok {
			break
		}
		chain = append(chain, anc)
		if anc.PPID == cur || anc.PPID <= 0 {
			break
		}
		cur = anc.PPID
	}
	return chain, nil
}
