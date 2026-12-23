package paths

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func linuxFS() *fakeFS { return newFakeFS(false) }

func canon(f *fakeFS, goos, cwd string) *Canonicalizer {
	return newCanonicalizer(Options{GOOS: goos, Cwd: cwd, MaxLookups: 1000}, f.ops())
}

// A path with no link resolves to itself, and a path that does not exist keeps its tail as written.
func TestPlainAndMissingPaths(t *testing.T) {
	f := linuxFS().dir("/srv/proj/a").file("/srv/proj/a/f")
	c := canon(f, "linux", "/srv/proj")
	for in, want := range map[string]string{
		"a":                "/srv/proj/a",
		"a/f":              "/srv/proj/a/f",
		"a/f/under-a-file": "/srv/proj/a/f/under-a-file",
		"a/missing/deeper": "/srv/proj/a/missing/deeper",
		"a/./b/../f":       "/srv/proj/a/f",
		"/":                "/",
		"../../..":         "/",
		"a/missing/../f":   "/srv/proj/a/f",
	} {
		if got := c.Canonicalize(in); !got.Understood() || got.Path != want {
			t.Errorf("Canonicalize(%q) = %+v, want %q", in, got, want)
		}
	}
}

// ".." after a link names the parent of the link's target, not the directory that holds the link.
func TestDotDotAfterALinkGoesThroughTheLink(t *testing.T) {
	f := linuxFS().dir("/srv/proj").dir("/srv/real/sub").link("/srv/proj/lnk", "/srv/real/sub")
	c := canon(f, "linux", "/srv/proj")
	got := c.Canonicalize("lnk/../x")
	if !got.Understood() || got.Path != "/srv/real/x" {
		t.Fatalf("lnk/../x = %+v, want /srv/real/x (lexically it would be /srv/proj/x)", got)
	}
	// A relative link target is read from the directory that holds the link.
	f.link("/srv/proj/rel", "../real/sub")
	if got := c.Canonicalize("rel/../x"); !got.Understood() || got.Path != "/srv/real/x" {
		t.Fatalf("rel/../x = %+v, want /srv/real/x", got)
	}
	// A link to a link, and a link in the middle of the path.
	f.link("/srv/proj/lnk2", "lnk").dir("/srv/real/sub/deep")
	if got := c.Canonicalize("lnk2/deep/../../x"); !got.Understood() || got.Path != "/srv/real/x" {
		t.Fatalf("lnk2/deep/../../x = %+v, want /srv/real/x", got)
	}
}

// ".." that leaves a component that does not exist returns to the part that does, whose links count again.
func TestDotDotBackIntoTheExistingPartResumesLookups(t *testing.T) {
	f := linuxFS().dir("/srv/proj").dir("/srv/real").link("/srv/proj/lnk", "/srv/real")
	c := canon(f, "linux", "/srv/proj")
	if got := c.Canonicalize("new/../lnk/x"); !got.Understood() || got.Path != "/srv/real/x" {
		t.Fatalf("new/../lnk/x = %+v, want /srv/real/x", got)
	}
}

// A link whose target is a network path is never followed and nothing under the target is looked up: the old
// resolver held one such lookup for 21 s.
func TestLinkToNetworkPathIsNotLookedUp(t *testing.T) {
	for _, c := range []struct {
		goos, cwd, link, target, host string
	}{
		{"windows", `D:\work`, `d:/work/lnk`, `\\example-host.invalid\share\secret`, "//example-host.invalid"},
		{"windows", `D:\work`, `d:/work/lnk`, `//example-host.invalid/share/secret`, "//example-host.invalid"},
		{"windows", `D:\work`, `d:/work/lnk`, `\\?\UNC\example-host.invalid\share\secret`, "//example-host.invalid"},
		{"linux", "/srv/work", "/srv/work/lnk", "//example-host.invalid/share/secret", "//example-host.invalid"},
		{"darwin", "/srv/work", "/srv/work/lnk", "//example-host.invalid/share/secret", "//example-host.invalid"},
	} {
		f := newFakeFS(c.goos == "windows").dir(c.cwd[:0]+strings.ReplaceAll(strings.ToLower(c.cwd), `\`, "/")).link(c.link, c.target)
		got := canon(f, c.goos, c.cwd).Canonicalize("lnk/x")
		if got.Reason != ReasonNetwork {
			t.Errorf("%s: got %+v, want network", c.goos, got)
		}
		if under := f.touchedUnder(c.host); len(under) != 0 {
			t.Errorf("%s: looked up the network target: %v", c.goos, under)
		}
		for _, p := range f.touched() {
			if strings.Contains(p, "example-host") || strings.Contains(p, "share") {
				t.Errorf("%s: looked up %q", c.goos, p)
			}
		}
		// The link itself is looked at (one Lstat, one Readlink), nothing more.
		if n := f.lookupCount(); n > 6 {
			t.Errorf("%s: %d lookups to refuse one link, want a few", c.goos, n)
		}
		// Not looked up, but read by name: the path as the link says it leads, for a caller that compares names.
		if !strings.HasSuffix(got.Lexical, "/share/secret/x") || !strings.Contains(got.Lexical, "example-host.invalid") {
			t.Errorf("%s: Lexical = %q, want the link target's name followed by the rest", c.goos, got.Lexical)
		}
	}
}

// The same against the real file system on a system that lets the test create the link, counting through the
// resolver's own seam so the proof is a count of lookups, not only a time.
func TestRealLinkToNetworkPathIsNotLookedUp(t *testing.T) {
	base := resolvedTempDir(t)
	target := `//example-host.invalid/share/secret`
	if runtime.GOOS == "windows" {
		target = `\\example-host.invalid\share\secret`
	}
	if err := os.Symlink(target, filepath.Join(base, "lnk")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	f := &countingOps{ops: nativeFS()}
	c := newCanonicalizer(Options{Cwd: base, MaxLookups: 1000, Deadline: time.Now().Add(time.Hour)}, f.wrap())
	got := c.Canonicalize("lnk/x")
	if got.Reason != ReasonNetwork {
		t.Fatalf("got %+v, want network", got)
	}
	if len(f.seen) == 0 {
		t.Fatal("no lookup was counted: the link itself was not read")
	}
	for _, p := range f.seen {
		if strings.Contains(p, "example-host") {
			t.Errorf("looked up %q", p)
		}
	}
}

type countingOps struct {
	ops  fsOps
	seen []string
}

func (c *countingOps) wrap() fsOps {
	o := c.ops
	o.lstat = func(p string) (fs.FileInfo, error) { c.seen = append(c.seen, p); return c.ops.lstat(p) }
	o.readlink = func(p string) (string, error) { c.seen = append(c.seen, p); return c.ops.readlink(p) }
	return o
}

// memoKeysWith lists the paths m holds a lookup's answer for whose spelling contains s.
func memoKeysWith(m *Memo, s string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	add := func(k string) {
		if strings.Contains(strings.ToLower(k), s) {
			out = append(out, k)
		}
	}
	for k := range m.lstats {
		add(k)
	}
	for k := range m.links {
		add(k)
	}
	for k := range m.longs {
		add(k)
	}
	for k := range m.drives {
		add(k)
	}
	return out
}

// resolvedTempDir is t.TempDir with its links and short names resolved.
func resolvedTempDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return base
}

func TestNetworkMountsAreNeverLookedUp(t *testing.T) {
	mk := func() *fakeFS {
		f := linuxFS().dir("/srv/proj").dir("/mnt/nas/share").dir("/mnt/fuse/x").dir("/mnt/other")
		f.mounts = []mountEntry{{"/mnt/nas", "nfs4"}, {"/mnt/fuse", "fuse.sshfs"}}
		f.link("/srv/proj/to-nas", "/mnt/nas/share").link("/srv/proj/rel-nas", "../../mnt/nas/share")
		f.link("/srv/proj/to-fuse", "/mnt/fuse/x").link("/srv/proj/to-other", "/mnt/other")
		return f
	}
	for _, in := range []string{"/mnt/nas", "/mnt/nas/share/f", "/mnt/fuse/x/f", "to-nas/f", "rel-nas/f", "to-fuse", "/mnt/nas/../nas/x"} {
		f := mk()
		got := canon(f, "linux", "/srv/proj").Canonicalize(in)
		if got.Reason != ReasonNetwork {
			t.Errorf("%q: got %+v, want network", in, got)
		}
		for _, p := range f.touched() {
			if strings.HasPrefix(p, "/mnt/nas") || strings.HasPrefix(p, "/mnt/fuse") {
				t.Errorf("%q: looked up %q on a network or FUSE mount", in, p)
			}
		}
	}
	// A local mount beside them is looked up and followed; the mount table is read once.
	f := mk()
	c := canon(f, "linux", "/srv/proj")
	if got := c.Canonicalize("to-other/f"); !got.Understood() || got.Path != "/mnt/other/f" {
		t.Fatalf("local link: got %+v", got)
	}
	c.Canonicalize("/mnt/nas/x")
	c.Canonicalize("/mnt/other")
	if len(f.mountReads) != 1 {
		t.Fatalf("mount table read %d times, want once", len(f.mountReads))
	}
	// An unreadable mount table shows nothing local: no lookups at all.
	f = mk()
	f.mountsErr = fs.ErrPermission
	if got := canon(f, "linux", "/srv/proj").Canonicalize("a"); got.Reason != ReasonNetwork || f.lookupCount() != 0 {
		t.Fatalf("unreadable mount table: got %+v after %d lookups, want network and 0", got, f.lookupCount())
	}
	// macOS compares names without regard to case.
	f = newFakeFS(false)
	f.fold = true
	f.dir("/Volumes/NAS/x")
	f.mounts = []mountEntry{{"/Volumes/NAS", "smbfs"}}
	got := canon(f, "darwin", "/").Canonicalize("/VOLUMES/nas/x")
	if got.Reason != ReasonNetwork || len(f.touchedUnder("/Volumes/NAS")) != 0 {
		t.Fatalf("darwin case: got %+v after %v", got, f.touched())
	}
	// A network mount at "/" refuses every path, with no lookup.
	f = linuxFS().dir("/srv/proj")
	f.mounts = []mountEntry{{"/", "nfs4"}}
	if got := canon(f, "linux", "/srv/proj").Canonicalize("a/b"); got.Reason != ReasonNetwork || f.lookupCount() != 0 {
		t.Fatalf("network mount at /: got %+v after %d lookups, want network and none", got, f.lookupCount())
	}
	// A FUSE mount at "/" likewise, and a mount nested in a local one only refuses its own subtree.
	f = linuxFS().dir("/srv/proj")
	f.mounts = []mountEntry{{"/", "fuse"}}
	if got := canon(f, "linux", "/srv/proj").Canonicalize("/etc/hosts"); got.Reason != ReasonNetwork || f.lookupCount() != 0 {
		t.Fatalf("fuse mount at /: got %+v after %d lookups", got, f.lookupCount())
	}
}

func TestWindowsNetworkDrivesAreNeverLookedUp(t *testing.T) {
	f := newFakeFS(true).dir("c:/work").dir("z:/share")
	f.remote["z:"] = true
	f.link("c:/work/lnk", `Z:\share`).link("c:/work/lnk2", `\\?\Z:\share`)
	for _, in := range []string{`Z:\share\x`, `/z/share/x`, `\\?\Z:\share`, `lnk\x`, `lnk2\x`} {
		f.lstats, f.readlinks = nil, nil
		got := canon(f, "windows", `C:\work`).Canonicalize(in)
		if got.Reason != ReasonNetwork {
			t.Errorf("%q: got %+v, want network", in, got)
		}
		if under := f.touchedUnder("z:"); len(under) != 0 {
			t.Errorf("%q: looked up %v on a network drive", in, under)
		}
	}
	if got := canon(f, "windows", `C:\work`).Canonicalize(`C:\work\x`); !got.Understood() {
		t.Errorf("a local drive: %+v", got)
	}
	// The drive type is asked once per drive.
	f.drives = nil
	c := canon(f, "windows", `C:\work`)
	c.Canonicalize(`Z:\a`)
	c.Canonicalize(`Z:\b`)
	if len(f.drives) != 1 {
		t.Fatalf("drive type asked %d times, want 1", len(f.drives))
	}
}

func TestLinkHopLimit(t *testing.T) {
	chain := func(n int) *fakeFS {
		f := linuxFS().dir("/srv/proj").dir("/srv/end")
		for i := 1; i <= n; i++ {
			next := fmt.Sprintf("l%d", i+1)
			if i == n {
				next = "/srv/end"
			}
			f.link(fmt.Sprintf("/srv/proj/l%d", i), next)
		}
		return f
	}
	if got := canon(chain(40), "linux", "/srv/proj").Canonicalize("l1/x"); !got.Understood() || got.Path != "/srv/end/x" {
		t.Errorf("40 hops: got %+v, want it resolved", got)
	}
	if got := canon(chain(41), "linux", "/srv/proj").Canonicalize("l1/x"); got.Reason != ReasonBudget {
		t.Errorf("41 hops: got %+v, want budget", got)
	}
	// A loop ends at the hop limit.
	loop := linuxFS().dir("/srv/proj").link("/srv/proj/a", "b").link("/srv/proj/b", "a")
	if got := canon(loop, "linux", "/srv/proj").Canonicalize("a/x"); got.Reason != ReasonBudget {
		t.Errorf("loop: got %+v, want budget", got)
	}
	// The cap is per path: a Canonicalizer that resolved a 40-hop path resolves another.
	f := chain(40)
	c := canon(f, "linux", "/srv/proj")
	c.Canonicalize("l1")
	if got := c.Canonicalize("l1"); !got.Understood() {
		t.Errorf("second 40-hop path: got %+v", got)
	}
}

func TestLookupCap(t *testing.T) {
	f := linuxFS().dir("/a/b/c/d/e/f")
	// Six components cost six Lstat calls.
	c := newCanonicalizer(Options{GOOS: "linux", MaxLookups: 6}, f.ops())
	if got := c.Canonicalize("/a/b/c/d/e/f"); !got.Understood() || lookupsOf(c) != 6 {
		t.Fatalf("at the cap: got %+v after %d lookups, want resolved after 6", got, lookupsOf(c))
	}
	f = linuxFS().dir("/a/b/c/d/e/f")
	c = newCanonicalizer(Options{GOOS: "linux", MaxLookups: 5}, f.ops())
	got := c.Canonicalize("/a/b/c/d/e/f")
	if got.Reason != ReasonBudget {
		t.Fatalf("past the cap: got %+v, want budget", got)
	}
	if n := f.lookupCount(); n != 5 || lookupsOf(c) != 5 {
		t.Fatalf("made %d lookups (counted %d) with a cap of 5", n, lookupsOf(c))
	}
	// The cap is the decision's, not the path's: a second path starts where the first stopped.
	if got := c.Canonicalize("/zzz"); got.Reason != ReasonBudget || f.lookupCount() != 5 {
		t.Fatalf("after the cap: got %+v, %d lookups", got, f.lookupCount())
	}
	// A path of 1000 components cannot spend a decision's default budget.
	deep := newCanonicalizer(Options{GOOS: "linux"}, linuxFS().dir("/x").ops())
	if got := deep.Canonicalize("/x" + strings.Repeat("/y", 1000)); got.Understood() && lookupsOf(deep) > DefaultMaxLookups {
		t.Fatalf("deep path cost %d lookups, over the default cap %d", lookupsOf(deep), DefaultMaxLookups)
	}
}

// A call whose lookup hangs waits for its deadline and no longer: its wait is one timer of the time left to the
// deadline, and when that timer fires the call returns, refused, with the lookup still running. The timer is the
// test's (deadlineTimer), fired as soon as the lookup has started, so the test reads what the call waited for,
// which the code decides, instead of timing the call on the wall clock, which a loaded machine decides.
func TestDeadlineIsABackstop(t *testing.T) {
	f := linuxFS().dir("/srv/proj")
	f.block = make(chan struct{})
	t.Cleanup(func() { close(f.block) })
	waitStuck(t, 0)
	var timers []time.Duration
	real := deadlineTimer
	deadlineTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		timers = append(timers, d)
		// The walk runs on a goroutine of its own: the timer fires once its lookup has started, as a deadline
		// passes only while one runs. It waits with no time limit of its own, as waitStuck does.
		for f.lookupCount() == 0 {
			time.Sleep(time.Millisecond)
		}
		fired := make(chan time.Time, 1)
		fired <- time.Time{}
		return fired, func() bool { return false }
	}
	t.Cleanup(func() { deadlineTimer = real })
	deadline := time.Now().Add(time.Hour)
	c := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: deadline}, f.ops())
	// The lookup never returns, so a call that returns did not wait for it; one that waits for it hangs, and the
	// test's own net names that instead of go test's time limit.
	returned := make(chan Resolution, 1)
	start := time.Now()
	go func() { returned <- c.Canonicalize("a/b") }()
	var got Resolution
	select {
	case got = <-returned:
	case <-time.After(time.Minute):
		t.Fatal("hung: the call waited for its stuck lookup after its deadline's timer fired")
	}
	end := time.Now()
	if got.Reason != ReasonDeadline || !c.abandoned {
		t.Fatalf("got %+v (lookup left running: %v), want deadline", got, c.abandoned)
	}
	if len(timers) != 1 || timers[0] > deadline.Sub(start) || timers[0] < deadline.Sub(end) {
		t.Fatalf("the call waited on timers %v, want one of the time left to its deadline, between %v and %v", timers, deadline.Sub(end), deadline.Sub(start))
	}
	if n, s := f.lookupCount(), stuckLookups.Load(); n != 1 || s != 1 {
		t.Fatalf("%d lookups started and %d left running, want the one hung lookup", n, s)
	}
	// After the deadline nothing more is looked up, and every call answers at once: no lookup and no walk on a
	// goroutine of its own, the only place a call waits.
	before, walks := f.lookupCount(), c.goWalks
	for i := 0; i < 50; i++ {
		if r := c.Canonicalize("c/d"); r.Reason != ReasonDeadline {
			t.Fatalf("later call: got %+v", r)
		}
	}
	if f.lookupCount() != before || c.goWalks != walks {
		t.Fatalf("after the deadline: lookups %d -> %d, walks on a goroutine %d -> %d, want none", before, f.lookupCount(), walks, c.goWalks)
	}
}

func TestDeadlineAlreadyPassedMakesNoLookup(t *testing.T) {
	f := linuxFS().dir("/srv/proj")
	c := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: time.Now().Add(-time.Second)}, f.ops())
	if got := c.Canonicalize("a"); got.Reason != ReasonDeadline || f.lookupCount() != 0 {
		t.Fatalf("got %+v after %d lookups, want deadline and 0", got, f.lookupCount())
	}
}

func TestDeadlineNotReachedResolves(t *testing.T) {
	f := linuxFS().dir("/srv/proj/a")
	c := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: time.Now().Add(time.Hour)}, f.ops())
	if got := c.Canonicalize("a"); !got.Understood() || got.Path != "/srv/proj/a" {
		t.Fatalf("got %+v", got)
	}
}

// A Windows junction or other reparse point Go reports as irregular is read once; a plain one is a directory.
func TestWindowsIrregularReparsePoints(t *testing.T) {
	f := newFakeFS(true).dir("d:/work").dir("d:/real")
	f.nodes["d:/work/junction"] = fakeNode{irr: true}
	ops := f.ops()
	ops.readlink = func(p string) (string, error) {
		f.mu.Lock()
		f.readlinks = append(f.readlinks, p)
		f.mu.Unlock()
		if strings.HasSuffix(p, "junction") {
			return `D:\real`, nil
		}
		return "", fs.ErrInvalid
	}
	c := newCanonicalizer(Options{GOOS: "windows", Cwd: `D:\work`}, ops)
	if got := c.Canonicalize(`junction\x`); !got.Understood() || got.Path != "d:/real/x" {
		t.Fatalf("junction: got %+v", got)
	}
	f.nodes["d:/work/cloud"] = fakeNode{irr: true}
	if got := c.Canonicalize(`cloud\x`); !got.Understood() || got.Path != "d:/work/cloud/x" {
		t.Fatalf("irregular, not a link: got %+v", got)
	}
}

func TestUnreadableLinkIsNotUnderstood(t *testing.T) {
	f := linuxFS().dir("/srv/proj").link("/srv/proj/lnk", "x")
	ops := f.ops()
	ops.readlink = func(string) (string, error) { return "", fs.ErrPermission }
	if got := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj"}, ops).Canonicalize("lnk/f"); got.Reason != ReasonLookup {
		t.Fatalf("got %+v, want lookup", got)
	}
}

// Real symlinks on the running system: the walk agrees with the file system.
func TestRealLinks(t *testing.T) {
	base := resolvedTempDir(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(base, "real", "sub", "deep"), 0o700))
	must(os.MkdirAll(filepath.Join(base, "proj"), 0o700))
	if err := os.Symlink(filepath.Join(base, "real", "sub"), filepath.Join(base, "proj", "lnk")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	must(os.Symlink(filepath.Join("..", "real"), filepath.Join(base, "proj", "rel")))
	c := NewCanonicalizer(Options{Cwd: filepath.Join(base, "proj"), MaxLookups: 5000, Deadline: time.Now().Add(time.Hour)})
	cases := map[string]string{
		"lnk":              filepath.Join(base, "real", "sub"),
		"lnk/deep/missing": filepath.Join(base, "real", "sub", "deep", "missing"),
		"lnk/../x":         filepath.Join(base, "real", "x"),
		"rel/sub":          filepath.Join(base, "real", "sub"),
		"missing/../lnk":   filepath.Join(base, "real", "sub"),
	}
	for in, want := range cases {
		got := c.Canonicalize(in)
		wantC := want
		if foldsCase(runtime.GOOS) {
			wantC = strings.ToLower(want)
		}
		if !got.Understood() || got.Path != filepath.ToSlash(wantC) {
			t.Errorf("Canonicalize(%q) = %+v, want %q", in, got, filepath.ToSlash(wantC))
		}
	}
	// Its answer is what EvalSymlinks gives for a path that exists.
	for _, in := range []string{"lnk", "lnk/deep", "rel/sub/deep"} {
		want, err := filepath.EvalSymlinks(filepath.Join(base, "proj", in))
		if err != nil {
			t.Fatal(err)
		}
		got := c.Canonicalize(in)
		if !strings.EqualFold(got.Path, filepath.ToSlash(want)) {
			t.Errorf("Canonicalize(%q) = %q, EvalSymlinks says %q", in, got.Path, filepath.ToSlash(want))
		}
	}
}

func TestParseMountinfo(t *testing.T) {
	data := `22 28 0:21 / /sys rw,nosuid shared:7 - sysfs sysfs rw
36 35 98:0 /mnt1 /mnt/nas rw,noatime master:1 - nfs4 server:/export rw,vers=4.2
40 35 0:44 / /mnt/with\040space rw - cifs //host/share rw
41 35 0:45 / /mnt/fuse rw,nosuid,nodev - fuse.sshfs user@host:/ rw
42 35 0:46 / /mnt/ext rw - ext4 /dev/sda1 rw
43 35 0:47 / /mnt/none rw -
short line
`
	got := parseMountinfo([]byte(data))
	want := []mountEntry{{"/mnt/nas", "nfs4"}, {"/mnt/with space", "cifs"}, {"/mnt/fuse", "fuse.sshfs"}}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %v, want %v", i, got[i], want[i])
		}
	}
	for _, name := range []string{"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "fuse", "fuseblk", "fuse.sshfs", "afs", "ceph", "autofs", "macfuse", "webdav"} {
		if !isNetworkFS(name) {
			t.Errorf("isNetworkFS(%q) = false", name)
		}
	}
	for _, name := range []string{"ext4", "xfs", "btrfs", "apfs", "tmpfs", "overlay", "ntfs", "proc", "devtmpfs", "hfs"} {
		if isNetworkFS(name) {
			t.Errorf("isNetworkFS(%q) = true", name)
		}
	}
}

// The system's own mount table reads without error where this package reads one.
func TestNativeMountTable(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/proc/self/mountinfo"); err != nil {
			t.Skipf("no /proc/self/mountinfo here: %v", err)
		}
	case "darwin":
	default:
		t.Skipf("no mount table is read on %s", runtime.GOOS)
	}
	if _, err := nativeFS().mounts(); err != nil {
		t.Fatalf("reading the mount table: %v", err)
	}
}

// IsSecretPathResolved follows a link to a secret and does not look up a network path.
func TestIsSecretPathResolved(t *testing.T) {
	base := resolvedTempDir(t)
	if err := os.WriteFile(filepath.Join(base, ".env"), []byte("k=v"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, ".env"), filepath.Join(base, "notes.txt")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	// A deadline no run reaches: past one every path is secret, which would hide whether the link was followed.
	if !IsSecretPathResolvedWithin(nil, base, "notes.txt", time.Hour) {
		t.Error("a link to .env was not reported secret")
	}
	if IsSecretPathResolvedWithin(nil, base, "other.txt", time.Hour) {
		t.Error("a plain missing file was reported secret")
	}
	// A link to a network path is checked by name: nothing under it is looked up.
	target := `//example-host.invalid/share/.env`
	if runtime.GOOS == "windows" {
		target = `\\example-host.invalid\share\.env`
	}
	if err := os.Symlink(target, filepath.Join(base, "net")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	m := NewMemo()
	IsSecretPathResolvedMemo(m, base, "net")
	IsSecretPathResolvedMemo(m, base, `//example-host.invalid/share/notes.txt`)
	if under := memoKeysWith(m, "example-host"); len(under) != 0 {
		t.Errorf("looked up the network names: %v", under)
	}
	if !IsSecretPathResolved(base, `//example-host.invalid/share/.env`) {
		t.Error("a secret name on a network path was not reported secret")
	}
}

// On a system that has a network or FUSE mount (WSL's /mnt/c is a 9p mount), a path under it is refused by the
// real mount table with no lookup at all.
func TestNativeMountedPathIsNotLookedUp(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("no mount table is read on %s", runtime.GOOS)
	}
	mounts, err := nativeFS().mounts()
	if err != nil {
		t.Skipf("cannot read the mount table here: %v", err)
	}
	var m *mountEntry
	for i := range mounts {
		if mounts[i].point != "/" && mounts[i].point != "" {
			m = &mounts[i]
			break
		}
	}
	if m == nil {
		t.Skip("this system has no network or FUSE mount to test against")
	}
	f := &countingOps{ops: nativeFS()}
	c := newCanonicalizer(Options{MaxLookups: 100}, f.wrap())
	got := c.Canonicalize(m.point + "/some/file")
	if got.Reason != ReasonNetwork {
		t.Fatalf("under %s (%s): got %+v, want network", m.point, m.fs, got)
	}
	// Its ancestors are local and may be looked at; nothing at or under the mount is.
	for _, p := range f.seen {
		if p == m.point || strings.HasPrefix(p, m.point+"/") {
			t.Fatalf("looked up %q on the %s mount at %s", p, m.fs, m.point)
		}
	}
}
