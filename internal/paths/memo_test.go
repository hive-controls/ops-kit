package paths

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

// TestKnownAnswersGiveTheWalksAnswer: a path walked again, or walked by another Canonicalizer of the same decision
// from answers the memo has, gets the answer of a walk that looks everything up, with no lookup and no charge; the
// lookup cap and the deadline refuse it as they refuse any other path.
func TestKnownAnswersGiveTheWalksAnswer(t *testing.T) {
	f := linuxFS().dir("/srv/proj/real/b").link("/srv/proj/l", "real")
	m := NewMemo()
	o := Options{GOOS: "linux", Cwd: "/srv/proj", MaxLookups: 1000, Deadline: time.Now().Add(time.Hour), Memo: m}
	a := newCanonicalizer(o, f.ops())
	first := a.Canonicalize("l/b/c")
	if !first.Understood() || first.Path != "/srv/proj/real/b/c" {
		t.Fatalf("first walk: %+v", first)
	}
	n, charged := f.lookupCount(), lookupsOf(a)
	if again := a.Canonicalize("l/b/c"); again != first || f.lookupCount() != n || lookupsOf(a) != charged {
		t.Errorf("the same path again: %+v after %d more lookups, want %+v and none", again, f.lookupCount()-n, first)
	}
	// Another Canonicalizer of the decision, at a cap of one lookup: the memo's answers cost nothing.
	o.MaxLookups = 1
	b := newCanonicalizer(o, f.ops())
	if got := b.Canonicalize("/srv/proj/l/b/c"); got != first || f.lookupCount() != n || lookupsOf(b) != 0 {
		t.Errorf("from the memo: %+v after %d lookups (%d charged), want %+v and none", got, f.lookupCount()-n, lookupsOf(b), first)
	}
	// Its one lookup (x does not exist, so y is kept as written), then a walk that needs another is refused, again and
	// again, with no lookup made.
	if got := b.Canonicalize("l/b/x/y"); got.Path != "/srv/proj/real/b/x/y" || lookupsOf(b) != 1 {
		t.Fatalf("one lookup under the cap: %+v, %d charged", got, lookupsOf(b))
	}
	for i := 0; i < 2; i++ {
		before := f.lookupCount()
		if got := b.Canonicalize("/srv/proj/real/zzz/q"); got.Reason != ReasonBudget || f.lookupCount() != before {
			t.Errorf("past the cap (%d): %+v after %d lookups, want the cap's refusal and none", i, got, f.lookupCount()-before)
		}
	}
	// Past the deadline a path resolved before is refused as any other path is.
	a.deadline = time.Now().Add(-time.Second)
	if got := a.Canonicalize("l/b/c"); got.Reason != ReasonDeadline {
		t.Errorf("after the deadline: %+v, want the deadline's refusal", got)
	}
}
