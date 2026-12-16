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
