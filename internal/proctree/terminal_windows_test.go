//go:build windows

package proctree_test

import (
	"os"
	"testing"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

// A console a person types into (PowerShell, cmd, Windows Terminal, Git Bash under Windows Terminal) is a terminal.
// CONIN$ opens this process's console input when it has a console; without one the test has nothing to check.
func TestIsTerminalAcceptsConsole(t *testing.T) {
	con, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no console attached: %v", err)
	}
	defer con.Close()
	if !proctree.IsTerminal(con) {
		t.Fatal("the console input must count as a terminal")
	}
}

// The console's input buffer can be emptied when this process has a console; without one there is nothing to check.
func TestDiscardTypedInputOnConsole(t *testing.T) {
	con, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no console attached: %v", err)
	}
	defer con.Close()
	if err := proctree.DiscardTypedInput(con); err != nil {
		t.Fatalf("the console's input buffer could not be emptied: %v", err)
	}
}
