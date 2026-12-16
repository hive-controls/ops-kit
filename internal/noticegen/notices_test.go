package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
)

// TestNoticesMatchLinkedModules fails when THIRD_PARTY_NOTICES lacks a module
// the release binary links, lists one it no longer links, or carries a
// licence text that differs from the file in the module. Fix it with:
//
//	go run ./internal/noticegen -o THIRD_PARTY_NOTICES
func TestNoticesMatchLinkedModules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list for every release target")
	}
	root := filepath.Join("..", "..")
	got, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES"))
	if err != nil {
		t.Fatal(err)
	}
	have := normalise(string(got))
	want, titles, err := render(root)
	if err != nil {
		t.Fatal(err)
	}
	haveTitles := map[string]bool{}
	lines := strings.Split(have, "\n")
	for i := 1; i+1 < len(lines); i++ {
		if lines[i-1] == rule && strings.HasPrefix(lines[i], "Module: ") && strings.HasPrefix(lines[i+1], "File: ") {
			haveTitles[lines[i]] = true
		}
	}
	for _, title := range titles {
		if !haveTitles[title] {
			t.Errorf("THIRD_PARTY_NOTICES is missing %q", title)
		}
		delete(haveTitles, title)
	}
	for extra := range haveTitles {
		t.Errorf("THIRD_PARTY_NOTICES lists %q, which the binary no longer links", extra)
	}
	if t.Failed() {
		return
	}
	if have != normalise(want) {
		t.Error("THIRD_PARTY_NOTICES differs from the licence files of the linked modules; regenerate it")
	}
}

// TestNoticesPassDenylist keeps the file acceptable to the repository's own
// hygiene gate (third-party copyright lines carry authors' addresses).
func TestNoticesPassDenylist(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "THIRD_PARTY_NOTICES"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range denylist.ScanBytes("THIRD_PARTY_NOTICES", raw, true) {
		t.Errorf("line %d: %s: %s", f.Line, f.Scrub, f.Message)
	}
}
