package paths

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMemoSharesLookups: the Canonicalizers of one decision that share a Memo look at each path component once;
// a second Canonicalizer resolving the same path makes no lookup of its own, and gets the same answer.
func TestMemoSharesLookups(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a", "b.txt")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewMemo()
	first := NewCanonicalizer(Options{Cwd: dir, Memo: m}).Canonicalize(p)
	n := m.Lookups()
	if n == 0 {
		t.Fatal("no lookup was counted")
	}
	second := NewCanonicalizer(Options{Cwd: dir, Memo: m}).Canonicalize(p)
	if m.Lookups() != n {
		t.Errorf("the second Canonicalizer made %d lookups of its own", m.Lookups()-n)
	}
	if first.Path != second.Path || first.Reason != second.Reason || first.Reason != ReasonNone {
		t.Errorf("answers differ: %+v and %+v", first, second)
	}
}
