// Package proctree inspects OS process ancestry to distinguish interactive
// human terminals from autonomous agent harness subprocesses.
package proctree

import (
	"os"
	"path/filepath"
	"strings"
)

// Ancestor describes one process in the current process's parent chain.
type Ancestor struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	Name string `json:"name"`
}

var knownAgentExecutables = map[string]bool{
	"claude":      true,
	"claude-code": true,
	"gemini":      true,
	"codex":       true,
	"kimi":        true,
	"kimi-code":   true,
	"grok":        true,
	"hermes":      true,
	"antigravity": true,
	"agy":         true,
	"opencode":    true,
	"t3":          true,
}

// InspectAncestry walks from the current process up through its parent PIDs.
func InspectAncestry() ([]Ancestor, error) {
	return inspectAncestry(os.Getpid())
}

// NormalizeProcName extracts the lowercase base executable name without Windows suffixes.
func NormalizeProcName(raw string) string {
	norm := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")))
	for _, suf := range []string{".exe", ".cmd", ".bat", ".com"} {
		norm = strings.TrimSuffix(norm, suf)
	}
	return norm
}

// IsAgentAncestor reports whether any ancestor (excluding self at index 0) matches a
// known autonomous AI harness executable, returning the matched name.
func IsAgentAncestor(chain []Ancestor) (bool, string) {
	for i, anc := range chain {
		if i == 0 && anc.PID == os.Getpid() {
			continue
		}
		norm := NormalizeProcName(anc.Name)
		if isAgentName(norm) {
			return true, norm
		}
	}
	return false, ""
}

// isAgentName reports whether a normalized executable name is a known agent harness or one of its helper
// processes: the name itself, or the name followed by "-", "_", "." or a space. Agents run tool commands through
// such helpers, and on Windows a helper can sit outside the agent's own process tree: Codex runs commands through
// codex-windows-sandbox-service, a Windows service whose parent is services.exe, and the T3 Code app runs as
// "T3 Code (Beta)".
func isAgentName(norm string) bool {
	if knownAgentExecutables[norm] {
		return true
	}
	for i := 0; i < len(norm); i++ {
		switch norm[i] {
		case '-', '_', '.', ' ':
			if knownAgentExecutables[norm[:i]] {
				return true
			}
		}
	}
	return false
}
