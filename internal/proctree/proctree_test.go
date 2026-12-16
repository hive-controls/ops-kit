package proctree_test

import (
	"os"
	"testing"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

func TestIsAgentAncestorAndNormalize(t *testing.T) {
	if got := proctree.NormalizeProcName(`C:\Users\example\bin\Claude.EXE`); got != "claude" {
		t.Fatalf("NormalizeProcName windows exe = %q, want claude", got)
	}

	agentChain := []proctree.Ancestor{
		{PID: os.Getpid(), PPID: 200, Name: "opskit"},
		{PID: 200, PPID: 100, Name: "zsh"},
		{PID: 100, PPID: 1, Name: "/usr/local/bin/claude"},
	}
	if ok, who := proctree.IsAgentAncestor(agentChain); !ok || who != "claude" {
		t.Fatalf("expected claude ancestor match, got ok=%v who=%q", ok, who)
	}

	humanChain := []proctree.Ancestor{
		{PID: os.Getpid(), PPID: 200, Name: "opskit"},
		{PID: 200, PPID: 100, Name: "zsh"},
		{PID: 100, PPID: 1, Name: "Terminal"},
	}
	if ok, who := proctree.IsAgentAncestor(humanChain); ok {
		t.Fatalf("unexpected agent ancestor match on human chain: %q", who)
	}
}

func TestInspectAncestryAndResolveCommand(t *testing.T) {
	chain, err := proctree.InspectAncestry()
	if err != nil {
		t.Fatalf("InspectAncestry: %v", err)
	}
	if len(chain) == 0 || chain[0].PID != os.Getpid() {
		t.Fatalf("expected InspectAncestry[0] PID=%d, got %+v", os.Getpid(), chain)
	}
	if _, err := proctree.ResolveCommand("go"); err != nil {
		t.Fatalf("expected go executable on PATH: %v", err)
	}
}

// The null device is a character device on every OS, so a check for a character device takes `< /dev/null` (or
// `< NUL`) for a terminal. IsTerminal must not: neither the null device nor a pipe nor a file is one.
func TestIsTerminalRefusesNullDevicePipeAndFile(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if info, err := null.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		t.Fatalf("precondition: %s should be a character device (mode %v, err %v)", os.DevNull, info.Mode(), err)
	}
	if proctree.IsTerminal(null) {
		t.Fatalf("%s must not count as a terminal", os.DevNull)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if proctree.IsTerminal(r) {
		t.Fatal("a pipe must not count as a terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if proctree.IsTerminal(f) || proctree.IsTerminal(nil) {
		t.Fatal("a file or nil must not count as a terminal")
	}
}

// Agent helper processes are recognised by the agent's name followed by a separator; human terminals are not.
func TestIsAgentAncestorHelperProcesses(t *testing.T) {
	self := proctree.Ancestor{PID: os.Getpid(), PPID: 300, Name: "opskit.exe"}
	for _, helper := range []string{"codex-windows-sandbox-service.exe", "T3 Code (Beta).exe", "codex-x86_64-pc-windows-msvc.exe", "claude_helper", "gemini.cmd"} {
		chain := []proctree.Ancestor{self, {PID: 300, PPID: 200, Name: "bash.exe"}, {PID: 200, PPID: 100, Name: helper}, {PID: 100, PPID: 4, Name: "services.exe"}}
		if ok, _ := proctree.IsAgentAncestor(chain); !ok {
			t.Errorf("%q must be recognised as an agent helper", helper)
		}
	}
	for _, human := range [][]string{
		{"bash.exe", "mintty.exe", "explorer.exe"},
		{"pwsh.exe", "WindowsTerminal.exe", "explorer.exe"},
		{"bash.exe", "OpenConsole.exe", "WindowsTerminal.exe"},
		{"zsh", "login", "Terminal"},
		{"bash", "sshd", "systemd"},
		{"bash", "codexx", "tmux"},
	} {
		chain := []proctree.Ancestor{self}
		for i, n := range human {
			chain = append(chain, proctree.Ancestor{PID: 300 - i, PPID: 299 - i, Name: n})
		}
		if ok, who := proctree.IsAgentAncestor(chain); ok {
			t.Errorf("human chain %v misread as agent %q", human, who)
		}
	}
}
