//go:build darwin

package proctree

import (
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func inspectAncestry(startPID int) ([]Ancestor, error) {
	var chain []Ancestor
	seen := map[int]bool{}
	cur := startPID
	for depth := 0; cur > 0 && depth < 64 && !seen[cur]; depth++ {
		seen[cur] = true
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", cur)
		if err != nil {
			if len(chain) == 0 {
				if cmdOut, psErr := exec.Command("ps", "-p", fmt.Sprintf("%d", cur), "-o", "ppid=,comm=").Output(); psErr == nil && len(cmdOut) > 0 {
					return []Ancestor{{PID: startPID, PPID: os.Getppid()}}, nil
				}
				return nil, fmt.Errorf("sysctl kern.proc.pid(%d): %w", cur, err)
			}
			break
		}
		ppid := int(kp.Eproc.Ppid)
		comm := unix.ByteSliceToString(kp.Proc.P_comm[:])
		chain = append(chain, Ancestor{
			PID:  cur,
			PPID: ppid,
			Name: comm,
		})
		if ppid == cur || ppid <= 0 {
			break
		}
		cur = ppid
	}
	return chain, nil
}
