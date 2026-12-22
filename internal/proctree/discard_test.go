package proctree_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

// Typed-ahead input can be dropped only on a terminal: on a file, a pipe or nothing it fails, so a caller never
// believes it was dropped when it was not.
func TestDiscardTypedInputRefusesWhatIsNotATerminal(t *testing.T) {
	if err := proctree.DiscardTypedInput(nil); err == nil {
		t.Fatal("nil: no error")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "in.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := proctree.DiscardTypedInput(f); err == nil {
		t.Fatal("a file: no error")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.Write([]byte("typed\n")); err != nil {
		t.Fatal(err)
	}
	if err := proctree.DiscardTypedInput(r); err == nil {
		t.Fatal("a pipe: no error")
	}
}
