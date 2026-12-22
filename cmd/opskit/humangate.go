package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// humanGate is how a command that grants what the policy floor withholds (override, hook trust, git-gate trust,
// fleet trust) or acts as the owner of a Cockpit's rooms (room owner, every action) makes sure a person runs it:
// standard input is a terminal, no known agent program is among its parent processes, and the person types "yes"
// on that terminal after reading what will happen. The first two can pass for a program that opens a console of
// its own and whose parent has exited (the parent chain then ends early); the typed answer stops it, unless it
// also types into that console (SECURITY.md lists that limit). No flag or environment variable skips any of the three.
type humanGate struct {
	isTTY    func() bool
	ancestry func() ([]proctree.Ancestor, error)
	answers  io.Reader // the terminal the answer is typed on
	// discard drops what was typed on that terminal and not read yet (proctree.DiscardTypedInput), so a question
	// asked after a wait reads only what is typed once it is shown. Nil: it cannot be done, and a command that needs
	// it does not ask.
	discard func() error
}

// stdinGate is the gate of a command whose standard input is stdin.
func stdinGate(stdin io.Reader) humanGate {
	g := humanGate{isTTY: func() bool { return isStdinTTY(stdin) }, ancestry: proctree.InspectAncestry, answers: stdin}
	if f, ok := stdin.(*os.File); ok {
		g.discard = func() error { return proctree.DiscardTypedInput(f) }
	}
	return g
}

// admit checks the terminal and the parent processes, and says why it refuses.
func (g humanGate) admit(cmdName string, stderr io.Writer) bool {
	if g.isTTY == nil || !g.isTTY() {
		fmt.Fprintf(stderr, "opskit %s: standard input is not a terminal. %s\n", cmdName, proctree.HumanTerminalAdvice)
		return false
	}
	if g.ancestry == nil {
		fmt.Fprintf(stderr, "opskit %s: the parent processes cannot be checked. %s\n", cmdName, proctree.HumanTerminalAdvice)
		return false
	}
	chain, err := g.ancestry()
	if err != nil {
		fmt.Fprintf(stderr, "opskit %s: the parent processes could not be checked: %v. %s\n", cmdName, err, proctree.HumanTerminalAdvice)
		return false
	}
	if isAgent, who := proctree.IsAgentAncestor(chain); isAgent {
		fmt.Fprintf(stderr, "opskit %s: refused: it runs under the agent program %q. %s\n", cmdName, who, proctree.HumanTerminalAdvice)
		return false
	}
	return true
}

// confirm shows what the command grants and grants it only when the person then types "yes". Anything else, an
// empty line or the end of input grants nothing.
func (g humanGate) confirm(cmdName string, grant []string, stderr io.Writer) bool {
	return g.ask(cmdName, "will grant", grant, "grant it", "nothing was granted", stderr)
}

// ask shows what the command will do (heading, then one indented line each) and is true only when the person
// then types "yes"; otherwise it says that refused happened (nothing was granted, nothing was sent).
func (g humanGate) ask(cmdName, heading string, lines []string, doIt, refused string, stderr io.Writer) bool {
	var sb strings.Builder // one write: a terminal-safe stream trims each write, which would drop the indents
	fmt.Fprintf(&sb, "opskit %s %s:\n", cmdName, heading)
	for _, line := range lines {
		fmt.Fprintf(&sb, "  %s\n", line)
	}
	fmt.Fprint(stderr, sb.String())
	if !g.typedYes("Type yes to "+doIt+": ", stderr) {
		fmt.Fprintf(stderr, "\nopskit %s: not confirmed; %s\n", cmdName, refused)
		return false
	}
	return true
}

// typedYes shows prompt and is true only when the person then types "yes" on the terminal.
func (g humanGate) typedYes(prompt string, stderr io.Writer) bool {
	return strings.TrimSpace(g.typed(prompt, stderr)) == "yes"
}

// typed shows prompt and returns the one line the person then types, or "" at the end of input. It reads that line
// alone (approvals.ReadLine), so a command that asks more than once on the same terminal never loses an answer.
func (g humanGate) typed(prompt string, stderr io.Writer) string {
	fmt.Fprint(stderr, prompt)
	answer, _ := approvals.ReadLine(g.answers)
	return answer
}
