package paths

import (
	"io/fs"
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
	if again := a.Canonicalize("l/b/c"); again != first || f.lookupCount() != n || lookupsOf(a) != charged || a.goWalks != 1 {
		t.Errorf("the same path again: %+v after %d more lookups and %d walks on a goroutine, want %+v, none and 1", again, f.lookupCount()-n, a.goWalks, first)
	}
	// Another Canonicalizer of the decision, at a cap of one lookup: the memo's answers (the mount table among them)
	// cost nothing, and the walk is made on the caller's goroutine.
	o.MaxLookups = 1
	b := newCanonicalizer(o, f.ops())
	if got := b.Canonicalize("/srv/proj/l/b/c"); got != first || f.lookupCount() != n || lookupsOf(b) != 0 || b.goWalks != 0 {
		t.Errorf("from the memo: %+v after %d lookups (%d charged, %d walks on a goroutine), want %+v and none", got, f.lookupCount()-n, lookupsOf(b), b.goWalks, first)
	}
	// Its one lookup (x does not exist, so y is kept as written), then a walk that needs another is refused, again and
	// again, with no lookup made.
	if got := b.Canonicalize("l/b/x/y"); got.Path != "/srv/proj/real/b/x/y" || lookupsOf(b) != 1 {
		t.Fatalf("one lookup under the cap: %+v, %d charged", got, lookupsOf(b))
	}
	for i := 0; i < 2; i++ {
		before := f.lookupCount()
		if got := b.Canonicalize("/srv/proj/real/zzz/q"); got.Reason != ReasonBudget || f.lookupCount() != before || b.goWalks != 1 {
			t.Errorf("past the cap (%d): %+v after %d lookups and %d walks on a goroutine, want the cap's refusal, none and 1 (x's)", i, got, f.lookupCount()-before, b.goWalks)
		}
	}
	// Past the deadline a path resolved before is refused as any other path is.
	a.deadline = time.Now().Add(-time.Second)
	if got := a.Canonicalize("l/b/c"); got.Reason != ReasonDeadline {
		t.Errorf("after the deadline: %+v, want the deadline's refusal", got)
	}
}

// TestKeptAnswersDoNotOutliveTheMemo: a walk the lookup cap stopped is not kept. Another Canonicalizer of the decision
// may put what the walk lacked into the shared Memo, and then the same path walked again resolves, with or without a
// deadline.
func TestKeptAnswersDoNotOutliveTheMemo(t *testing.T) {
	for _, dl := range []time.Time{{}, time.Now().Add(time.Hour)} {
		f := linuxFS().dir("/srv/proj/real/b/c/d")
		m := NewMemo()
		a := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", MaxLookups: 2, Deadline: dl, Memo: m}, f.ops())
		if r := a.Canonicalize("/srv/proj/real/b/c/d"); r.Reason != ReasonBudget {
			t.Fatalf("deadline zero=%v: setup: %+v", dl.IsZero(), r)
		}
		b := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: dl, Memo: m}, f.ops())
		if r := b.Canonicalize("/srv/proj/real/b/c/d"); !r.Understood() {
			t.Fatalf("deadline zero=%v: setup b: %+v", dl.IsZero(), r)
		}
		if got := a.Canonicalize("/srv/proj/real/b/c/d"); !got.Understood() || got.Path != "/srv/proj/real/b/c/d" {
			t.Errorf("deadline zero=%v: after the Memo was filled: %+v, want it resolved as a fresh walk resolves it", dl.IsZero(), got)
		}
	}
}

// inlineGuard wraps ops so that a test fails when any file-system call is made while *c walks from known answers
// alone (memoOnly): that walk runs on the caller's goroutine, where the deadline cannot stop a call that blocks.
func inlineGuard(t *testing.T, ops fsOps, c **Canonicalizer) fsOps {
	bad := func(what, p string) {
		if (*c).memoOnly {
			t.Errorf("%s(%q) called by the walk from known answers", what, p)
		}
	}
	return fsOps{
		lstat:       func(p string) (fs.FileInfo, error) { bad("lstat", p); return ops.lstat(p) },
		readlink:    func(p string) (string, error) { bad("readlink", p); return ops.readlink(p) },
		longName:    func(p string) (string, error) { bad("longName", p); return ops.longName(p) },
		remoteDrive: func(d string) bool { bad("remoteDrive", d); return ops.remoteDrive(d) },
		mounts:      func() ([]mountEntry, error) { bad("mounts", ""); return ops.mounts() },
	}
}

// TestTheWalkFromKnownAnswersMakesNoFileSystemCall: in every shape (Linux and macOS with links and a network mount,
// Windows with a link, an 8.3 name, a remote drive, UNC and a drive with nothing on it), at a large and at small caps,
// with paths repeated on several Canonicalizers sharing one Memo, the walk on the caller's goroutine calls nothing
// that could block.
func TestTheWalkFromKnownAnswersMakesNoFileSystemCall(t *testing.T) {
	lin := linuxFS().dir("/srv/proj/real/b").link("/srv/proj/l", "real").link("/srv/proj/n", "/net/x").dir("/net/x")
	lin.mounts = []mountEntry{{point: "/net", fs: "nfs"}}
	mac := newFakeFS(false).dir("/srv/proj/real/b").link("/srv/proj/l", "real").dir("/Volumes/NAS/x")
	mac.fold = true
	mac.mounts = []mountEntry{{point: "/Volumes/NAS", fs: "smbfs"}}
	win := newFakeFS(true).dir("c:/Program Files/app").link("c:/w/l", "c:/Program Files").dir("z:/share")
	win.remote["z:"] = true
	for _, c := range []struct {
		goos, cwd string
		f         *fakeFS
		paths     []string
	}{
		{"linux", "/srv/proj", lin, []string{"l/b/c", "/srv/proj/l/b/c", "n/y", "/net/x/y", "l/../real/b", "zz/q", "l/b/c", "~/x"}},
		{"darwin", "/srv/proj", mac, []string{"l/b/c", "L/B/C", "/VOLUMES/nas/x", "l/b/c", "zz/q"}},
		{"windows", `c:\w`, win, []string{`c:\PROGRA~1\app`, `l\app`, `z:\share\f`, `\\host\s\f`, `l\app`, `c:\PROGRA~1\app`, `d:\x`}},
	} {
		m := NewMemo()
		for _, limit := range []int{1000, 2, 1} {
			var cz *Canonicalizer
			cz = newCanonicalizer(Options{GOOS: c.goos, Cwd: c.cwd, Home: "/srv/home", MaxLookups: limit, Deadline: time.Now().Add(time.Hour), Memo: m},
				inlineGuard(t, c.f.ops(), &cz))
			for round := 0; round < 3; round++ {
				for _, p := range c.paths {
					cz.Canonicalize(p)
				}
			}
		}
	}
}

// TestTheMountTableIsReadOncePerDecision: on Linux and macOS the Canonicalizers of one decision (one Memo) read the
// mount table once, so a second Canonicalizer's first path is resolved from known answers on the caller's goroutine,
// and a table that cannot be read gives every one of them the same answer as before: nothing is shown local, and
// nothing is looked up. Without a shared Memo each Canonicalizer reads its own, as before.
func TestTheMountTableIsReadOncePerDecision(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		f := newFakeFS(false).dir("/srv/proj/real/b").link("/srv/proj/l", "real").dir("/net/x")
		f.fold = goos == "darwin"
		f.mounts = []mountEntry{{point: "/net", fs: "nfs"}}
		m := NewMemo()
		o := Options{GOOS: goos, Cwd: "/srv/proj", Deadline: time.Now().Add(time.Hour), Memo: m}
		a, b := newCanonicalizer(o, f.ops()), newCanonicalizer(o, f.ops())
		first := a.Canonicalize("l/b/c")
		if !first.Understood() || first.Path != "/srv/proj/real/b/c" {
			t.Fatalf("%s: first walk: %+v", goos, first)
		}
		if got := b.Canonicalize("/srv/proj/l/b/c"); got != first || b.goWalks != 0 {
			t.Errorf("%s: the second Canonicalizer's first path: %+v after %d walks on a goroutine, want %+v from known answers", goos, got, b.goWalks, first)
		}
		if got := b.Canonicalize("/net/x/y"); got.Reason != ReasonNetwork || len(f.touchedUnder("/net")) != 0 {
			t.Errorf("%s: a path on the network mount: %+v after %v", goos, got, f.touched())
		}
		if len(f.mountReads) != 1 {
			t.Errorf("%s: two Canonicalizers of one decision read the mount table %d times, want once", goos, len(f.mountReads))
		}
		newCanonicalizer(Options{GOOS: goos, Cwd: "/srv/proj"}, f.ops()).Canonicalize("l/b/c")
		if len(f.mountReads) != 2 {
			t.Errorf("%s: a Canonicalizer with no Memo of its caller's read the table %d times in all, want its own read too", goos, len(f.mountReads))
		}

		bad := newFakeFS(false).dir("/srv/proj/a")
		bad.fold = goos == "darwin"
		bad.mountsErr = fs.ErrPermission
		m = NewMemo()
		for i, dl := range []time.Time{time.Now().Add(time.Hour), {}} {
			c := newCanonicalizer(Options{GOOS: goos, Cwd: "/srv/proj", Deadline: dl, Memo: m}, bad.ops())
			if got := c.Canonicalize("a"); got.Reason != ReasonNetwork || bad.lookupCount() != 0 {
				t.Errorf("%s: unreadable mount table, Canonicalizer %d: %+v after %d lookups, want network and none", goos, i, got, bad.lookupCount())
			}
		}
		if len(bad.mountReads) != 1 {
			t.Errorf("%s: the unreadable table was read %d times, want once", goos, len(bad.mountReads))
		}
	}
}

// TestNothingIsReadAfterALookupWasAbandoned: once a lookup of a Canonicalizer passed the deadline and was left
// running, every later call is refused at once, without a lookup, whatever the clock says (a deadline with no
// monotonic reading and a wall clock that steps back).
func TestNothingIsReadAfterALookupWasAbandoned(t *testing.T) {
	f := linuxFS().dir("/srv/proj")
	f.block = make(chan struct{})
	t.Cleanup(func() { close(f.block) })
	c := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: time.Now().Add(time.Hour)}, f.ops())
	// Until a lookup of c is left running: a call is also refused before any lookup starts when this goroutine
	// stalled past the deadline, or while other lookups are still stuck. Each call is a refusal; a refusal for a
	// lookup left running without the mark is the failure, whatever the timing.
	for i := 0; !c.abandoned; i++ {
		if i == 1000 {
			t.Fatal("no lookup was left running in 1,000 calls")
		}
		c.deadline = time.Now().Add(80 * time.Millisecond)
		got := c.Canonicalize("a/b")
		if got.Reason != ReasonDeadline {
			t.Fatalf("got %+v, want the deadline's refusal", got)
		}
		if got.Detail == "a lookup did not finish before the deadline" && !c.abandoned {
			t.Fatalf("a lookup was left running and the Canonicalizer is not marked: %+v", got)
		}
	}
	before := f.lookupCount()
	c.deadline = time.Now().Add(300 * time.Millisecond) // as if the clock stepped back
	if got := c.Canonicalize("c/d"); got.Reason != ReasonDeadline || f.lookupCount() != before {
		t.Errorf("after the abandoned lookup: %+v after %d more lookups, want the deadline's refusal and none", got, f.lookupCount()-before)
	}
}
