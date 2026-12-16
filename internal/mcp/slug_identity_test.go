package mcp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/store"
)

// A git that cannot answer must not let a memory write or a bus message be filed under a guessed
// project; an explicit project (which never asks git) still works.
func TestMemoryAndBusWritesRefuseWhenGitCannotIdentifyTheProject(t *testing.T) {
	root := t.TempDir()
	res := isolatedPaths(t, root)
	repoDir := filepath.Join(root, "folder-name")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	mem, err := store.OpenMemoryStore(filepath.Join(root, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	bus, err := store.OpenMessageStore(filepath.Join(root, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	t.Setenv("PATH", t.TempDir()) // git cannot start

	srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version:   "0.1.0-test",
		RepoRoot:  repoDir,
		Runtime:   "claude",
		MachineID: "mac-test",
		Resolver:  res,
		Memory:    mem,
		Messages:  bus,
		EnvLookup: func(string) (string, bool) { return "", false },
	})

	txt, isErr := callToolText(t, srv, 1, "write_memory", map[string]any{"title": "T", "summary": "S", "body": "B", "kind": "note"})
	if !isErr || !strings.Contains(txt, "git did not answer") {
		t.Fatalf("write_memory without a project and without git: (%v, %q), want an error naming git", isErr, txt)
	}
	if txt, isErr := callToolText(t, srv, 2, "send_message", map[string]any{"to_project": "elsewhere", "subject": "s", "body": "b", "kind": "brief"}); !isErr || !strings.Contains(txt, "git did not answer") {
		t.Fatalf("send_message without a sender project and without git: (%v, %q), want an error naming git", isErr, txt)
	}
	if txt, isErr := callToolText(t, srv, 3, "manage_thread", map[string]any{"action": "start", "name": "n"}); !isErr || !strings.Contains(txt, "git did not answer") {
		t.Fatalf("manage_thread start without a project and without git: (%v, %q), want an error naming git", isErr, txt)
	}
	if txt, isErr := callToolText(t, srv, 4, "write_memory", map[string]any{"title": "T", "summary": "S", "body": "B", "kind": "note", "project": "chosen"}); isErr {
		t.Fatalf("write_memory with an explicit project must not need git: %q", txt)
	}
}
