package paths

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A six-component path holding two links: /a/l1/b/l2/c/d, where l1 and l2 are links to directories.
//
// The fake file system measures the walk itself; the real one adds what the system calls cost. Neither keeps a
// cache between calls: every iteration resolves the path from the root.
func BenchmarkCanonicalizeSixComponentsTwoLinksFake(b *testing.B) {
	f := linuxFS().dir("/a/real1/b").dir("/a/real1/b/real2/c").dir("/a/real2x")
	f.link("/a/l1", "real1").link("/a/real1/b/l2", "/a/real2x")
	f.dir("/a/real2x/c")
	c := newCanonicalizer(Options{GOOS: "linux", MaxLookups: 1 << 30}, f.ops())
	if got := c.Canonicalize("/a/l1/b/l2/c/d"); !got.Understood() || got.Path != "/a/real2x/c/d" {
		b.Fatalf("setup: %+v", got)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Canonicalize("/a/l1/b/l2/c/d")
	}
	b.ReportMetric(float64(lookupsOf(c))/float64(b.N+1), "lookups/op")
}

func BenchmarkCanonicalizeSixComponentsTwoLinksReal(b *testing.B) { benchReal(b, false) }

// With a deadline each path is resolved on its own goroutine: this is what the policy callers pay.
func BenchmarkCanonicalizeSixComponentsTwoLinksRealDeadline(b *testing.B) { benchReal(b, true) }

func benchReal(b *testing.B, deadline bool) {
	base, err := filepath.EvalSymlinks(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	for _, d := range []string{"real1/b", "real2/c"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.Symlink("real1", filepath.Join(base, "l1")); err != nil {
		b.Skipf("cannot create a symbolic link here: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, "real2"), filepath.Join(base, "real1", "b", "l2")); err != nil {
		b.Skipf("cannot create a symbolic link here: %v", err)
	}
	// Six components below the temp directory: l1, b, l2, c, d (and the base as the working directory).
	o := Options{Cwd: base, MaxLookups: 1 << 30}
	if deadline {
		o.Deadline = time.Now().Add(time.Hour)
	}
	c := NewCanonicalizer(o)
	in := "l1/b/l2/c/d"
	if got := c.Canonicalize(in); !got.Understood() {
		b.Fatalf("setup: %+v", got)
	}
	before := lookupsOf(c)
	c.Canonicalize(in)
	perOp := lookupsOf(c) - before
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Canonicalize(in)
	}
	b.ReportMetric(float64(perOp), "lookups/op")
}
