package proctree

import (
	"os/exec"
	"strings"
)

// ResolveCommand looks up an executable on PATH without spawning a shell.
func ResolveCommand(bin string) (string, error) {
	trimmed := strings.TrimSpace(bin)
	if trimmed == "" {
		return "", exec.ErrNotFound
	}
	return exec.LookPath(trimmed)
}
