package policy

import (
	"fmt"
	"strings"
)

// launcherCommands start the program named among their arguments without being shell wrappers the analyser strips:
// Windows `start`, `winpty`, BSD `script <file> <command...>` and `runas`. A human-only opskit command behind one of
// them is still found.
var launcherCommands = map[string]bool{"start": true, "winpty": true, "script": true, "runas": true}

// humanOnlySubcommand returns the opskit command that only a person may run (override, hook trust, git-gate
// trust, fleet trust) that the simple command cmd args invokes, directly, through a launcher or through
// `go run <path>/opskit`. A call that only asks for its help (`opskit override --help`) is not one. Text that merely
// mentions such a command (echo, grep, a commit message) is not a call of it.
func humanOnlySubcommand(cmd string, args []string) (string, bool) {
	norm := normalizeCommandName(cmd)
	switch {
	case norm == "opskit":
		return humanOnlyArgs(args)
	case norm == "go" && len(args) > 0 && args[0] == "run":
		for i := 1; i < len(args); i++ {
			if strings.HasPrefix(args[i], "-") {
				continue
			}
			if normalizeCommandName(args[i]) == "opskit" {
				return humanOnlyArgs(args[i+1:])
			}
			return "", false
		}
	case launcherCommands[norm]:
		for i, a := range args {
			if normalizeCommandName(a) == "opskit" {
				return humanOnlyArgs(args[i+1:])
			}
		}
	}
	return "", false
}

func humanOnlyArgs(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	var name string
	var rest []string
	switch {
	case args[0] == "override":
		name, rest = "opskit override", args[1:]
	case len(args) >= 2 && args[1] == "trust" && (args[0] == "hook" || args[0] == "git-gate" || args[0] == "fleet"):
		name, rest = "opskit "+args[0]+" trust", args[2:]
	default:
		return "", false
	}
	if len(rest) == 1 {
		switch rest[0] {
		case "-h", "--help", "-help", "help":
			return "", false
		}
	}
	return name, true
}

// humanOnlyFinding is the permanent finding for an agent tool call that runs a human-only opskit command.
func humanOnlyFinding(name string) *ruleFinding {
	return &ruleFinding{
		RuleID:    ruleOverrideTamper,
		Reason:    fmt.Sprintf("%q grants what the policy floor withholds; agent tool calls may not run it", name),
		ActionKey: "override-tamper:human-only:" + strings.TrimPrefix(name, "opskit "),
		Guidance:  "a person must run it in their own terminal",
	}
}
