// Package shells is the table of which shell runs a harness tool's command text (ADR-0009 Decision 3), and how
// each row is known. The hook reads it to pick the dialect; phone approval reads it to know where a command's text
// is known to be what runs (only a measured row).
package shells

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// ShellDialect is one row of the table that says which shell runs a tool's command text (ADR-0009 Decision 3).
// A tool call that matches no row is read as bash, as every call was before the table existed; ADR-0009 step 4
// turns that default into "not understood". Rows are added only with evidence, and each has a test that feeds a
// real payload through Run.
type ShellDialect struct {
	Harness string
	Tool    string
	GOOS    string // "" for every operating system
	Dialect policy.Dialect
	// Evidence says how the row is known, for opskit doctor.
	Evidence string
}

// shellDialects is the table.
var shellDialects = []ShellDialect{
	// Claude Code's PowerShell tool passes its script in tool_input.command (hooks reference, ADR-0009 C15).
	{Harness: "claude", Tool: "PowerShell", Dialect: policy.DialectPowerShell, Evidence: "documented"},
	// Antigravity's run_command runs its CommandLine with PowerShell 7 on Windows (measured, ADR-0009 C16).
	{Harness: "antigravity", Tool: "run_command", GOOS: "windows", Dialect: policy.DialectPowerShell, Evidence: "measured"},
}

// DialectFor returns the dialect of a tool call's command text.
func DialectFor(harnessName, tool, goos string) policy.Dialect {
	if r, ok := DialectRow(harnessName, tool, goos); ok {
		return r.Dialect
	}
	return policy.DialectBash
}

// DialectRow returns the table row for a tool call, and false when no row matches (the call is then read as bash,
// which is a default, not knowledge).
func DialectRow(harnessName, tool, goos string) (ShellDialect, bool) {
	if goos == "" {
		goos = runtime.GOOS
	}
	for _, r := range shellDialects {
		if r.Harness == harnessName && r.Tool == tool && (r.GOOS == "" || r.GOOS == goos) {
			return r, true
		}
	}
	return ShellDialect{}, false
}

// ShellMeasured reports whether the shell that runs a tool call's text is known for certain: its row in the table
// was measured, not documented or assumed. Phone approval offers nothing else (approvals.Input.ShellMeasured).
func ShellMeasured(harnessName, tool, goos string) bool {
	r, ok := DialectRow(harnessName, tool, goos)
	return ok && r.Evidence == "measured"
}

// ShellDialects returns the table's rows for one harness on one operating system, for opskit doctor.
func ShellDialects(harnessName, goos string) []ShellDialect {
	if goos == "" {
		goos = runtime.GOOS
	}
	var out []ShellDialect
	for _, r := range shellDialects {
		if r.Harness == harnessName && (r.GOOS == "" || r.GOOS == goos) {
			out = append(out, r)
		}
	}
	return out
}

// MeasuredShells returns the rows measured on goos: the only harness tools whose calls phone approval can offer.
func MeasuredShells(goos string) []ShellDialect {
	if goos == "" {
		goos = runtime.GOOS
	}
	var out []ShellDialect
	for _, r := range shellDialects {
		if r.Evidence == "measured" && (r.GOOS == "" || r.GOOS == goos) {
			out = append(out, r)
		}
	}
	return out
}

// PhoneApprovalShellLine says plainly, for opskit doctor and opskit approvals status, where on goos phone approval
// can be offered and why nowhere else: a request is offered only for a call whose shell was measured.
func PhoneApprovalShellLine(goos string) string {
	if goos == "" {
		goos = runtime.GOOS
	}
	const why = "a phone approves a command's text, and only where the shell that runs it was measured is that text known to be what runs"
	rows := MeasuredShells(goos)
	if len(rows) == 0 {
		return fmt.Sprintf("not offered on this host: no harness's shell is measured on %s (%s)", goos, why)
	}
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		names = append(names, r.Harness+" "+r.Tool)
	}
	return fmt.Sprintf("offered only for %s on %s; not offered for any other harness or tool, whose shell is not measured (%s)", strings.Join(names, ", "), goos, why)
}
