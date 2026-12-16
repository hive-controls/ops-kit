//go:build !windows && !darwin

package proctree

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func inspectAncestry(startPID int) ([]Ancestor, error) {
	if runtime.GOOS == "linux" {
		if chain, err := inspectLinuxProc(startPID); err == nil && len(chain) > 0 {
			return chain, nil
		}
	}

	out, err := exec.Command("ps", "-eo", "pid=,ppid=,comm=").Output()
	if err != nil {
		return nil, fmt.Errorf("inspect process table: %w", err)
	}

	byPID := make(map[int]Ancestor)
	for _, rawLine := range bytes.Split(out, []byte("\n")) {
		fields := strings.Fields(string(rawLine))
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || pid <= 0 {
			continue
		}
		name := strings.Join(fields[2:], " ")
		byPID[pid] = Ancestor{PID: pid, PPID: ppid, Name: name}
	}
	return walkAncestorMap(startPID, byPID), nil
}

func inspectLinuxProc(startPID int) ([]Ancestor, error) {
	byPID := make(map[int]Ancestor)
	cur := startPID
	seen := map[int]bool{}
	for depth := 0; cur > 0 && depth < 64 && !seen[cur]; depth++ {
		seen[cur] = true
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cur))
		if err != nil {
			break
		}
		line := string(raw)
		lpar := strings.IndexByte(line, '(')
		rpar := strings.LastIndexByte(line, ')')
		if lpar < 0 || rpar <= lpar {
			break
		}
		comm := line[lpar+1 : rpar]
		rest := strings.Fields(line[rpar+1:])
		if len(rest) < 2 {
			break
		}
		ppid, err := strconv.Atoi(rest[1])
		if err != nil {
			break
		}
		byPID[cur] = Ancestor{PID: cur, PPID: ppid, Name: comm}
		if ppid == cur || ppid <= 0 {
			break
		}
		cur = ppid
	}
	return walkAncestorMap(startPID, byPID), nil
}

func walkAncestorMap(startPID int, byPID map[int]Ancestor) []Ancestor {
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
	return chain
}
