package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// linkChain makes n absolute links at depth d: /w/d1/.../dd/l1 -> .../l2 -> ... -> ln -> /w/target.
func linkChain(f *fakeFS, depth, n int) (dir string) {
	dir = "/w"
	for i := 1; i <= depth; i++ {
		dir += fmt.Sprintf("/d%d", i)
	}
	f.dir(dir).dir("/w").file("/w/target")
	for i := 1; i <= n; i++ {
		to := fmt.Sprintf("%s/l%d", dir, i+1)
		if i == n {
			to = "/w/target"
		}
		f.link(fmt.Sprintf("%s/l%d", dir, i), to)
	}
	return dir
}

// Every path through a link walks its directories again; the same lookup is made once and charged once, so the cap
// of 128 distinct lookups is spent on distinct things.
func TestSameLookupIsChargedOnce(t *testing.T) {
	f := linuxFS()
	dir := linkChain(f, 12, 15)
	c := newCanonicalizer(Options{GOOS: "linux"}, f.ops()) // the default cap
	got := c.Canonicalize(dir + "/l1")
	if !got.Understood() || got.Path != "/w/target" {
		t.Fatalf("15 links at depth 12: got %+v, want /w/target", got)
	}
	n := f.lookupCount()
	if n != lookupsOf(c) || n > 60 {
		t.Fatalf("made %d lookups, charged %d, want equal and about 12+15*2+1", n, lookupsOf(c))
	}
	// The same path again, and another through the same chain, cost nothing.
	c.Canonicalize(dir + "/l1")
	c.Canonicalize(dir + "/l7/x")
	if f.lookupCount() != n || lookupsOf(c) != n {
		t.Fatalf("repeats cost %d more lookups", f.lookupCount()-n)
	}
	// 39 links still fit under 128 distinct lookups; 60 do not (and pass the hop limit).
	f = linuxFS()
	dir = linkChain(f, 12, 39)
	if got := newCanonicalizer(Options{GOOS: "linux"}, f.ops()).Canonicalize(dir + "/l1"); !got.Understood() {
		t.Fatalf("39 links: got %+v", got)
	}
	f = linuxFS()
	dir = linkChain(f, 12, 60)
	if got := newCanonicalizer(Options{GOOS: "linux"}, f.ops()).Canonicalize(dir + "/l1"); got.Reason != ReasonBudget {
		t.Fatalf("60 links: got %+v, want budget", got)
	}
}

func TestSecretVerdictByReason(t *testing.T) {
	for _, r := range []Reason{ReasonBudget, ReasonDeadline, ReasonLookup} {
		if !secretVerdict(Resolution{Reason: r, Lexical: "/srv/notes.txt"}) {
			t.Errorf("%s: a path stopped by a bound was not reported secret", r)
		}
	}
	for _, r := range []Reason{ReasonNetwork, ReasonName, ReasonSyntax} {
		if secretVerdict(Resolution{Reason: r, Lexical: "/srv/notes.txt"}) {
			t.Errorf("%s: a plain name was reported secret", r)
		}
		if !secretVerdict(Resolution{Reason: r, Lexical: "//host/share/.env"}) {
			t.Errorf("%s: a secret name was not reported", r)
		}
	}
	if !secretVerdict(Resolution{Path: "/srv/.env"}) || secretVerdict(Resolution{Path: "/srv/notes.txt"}) {
		t.Error("a resolved path is judged by its name")
	}
}

// The verdict the policy gets, end to end through real links: a chain the walk can finish is followed to the secret;
// one it cannot finish is not shown safe.
func TestIsSecretPathResolvedThroughChains(t *testing.T) {
	base := resolvedTempDir(t)
	if err := os.WriteFile(filepath.Join(base, ".env"), []byte("k=v"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "plain.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := func(name string, depth, n int, to string) string {
		dir := filepath.Join(base, name)
		for i := 1; i <= depth; i++ {
			dir = filepath.Join(dir, fmt.Sprintf("d%d", i))
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= n; i++ {
			target := filepath.Join(dir, fmt.Sprintf("l%d", i+1))
			if i == n {
				target = to
			}
			if err := os.Symlink(target, filepath.Join(dir, fmt.Sprintf("l%d", i))); err != nil {
				t.Skipf("cannot create a symbolic link here: %v", err)
			}
		}
		return filepath.Join(dir, "l1")
	}
	for _, c := range []struct {
		name         string
		depth, n     int
		to           string
		want         bool
		whyTheAnswer string
	}{
		{"c1", 13, 11, filepath.Join(base, ".env"), true, "11 links at depth 13 ending in .env are followed"},
		{"c2", 12, 15, filepath.Join(base, ".env"), true, "15 links at depth 12 ending in .env are followed"},
		{"c3", 12, 15, filepath.Join(base, "plain.txt"), false, "the same chain to a plain file is followed and is not secret"},
		{"c4", 12, 39, filepath.Join(base, ".env"), true, "39 links ending in .env"},
		{"c5", 12, 60, filepath.Join(base, "plain.txt"), true, "60 links are more than the walk follows: not shown safe"},
		{"c6", 2, 200, filepath.Join(base, "plain.txt"), true, "200 links: not shown safe"},
	} {
		link := chain(c.name, c.depth, c.n, c.to)
		if got := IsSecretPathResolvedWithin(nil, base, link, time.Hour); got != c.want {
			t.Errorf("%s: IsSecretPathResolved = %v, want %v", c.whyTheAnswer, got, c.want)
		}
	}
	// A link at the end of 140 nested directories: more components than the cap.
	deep := filepath.Join(base, "deep")
	for i := 0; i < 140; i++ {
		deep = filepath.Join(deep, "n")
	}
	if runtime.GOOS == "windows" && len(deep) > 240 {
		deep = `\\?\` + deep
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Skipf("cannot make 140 nested directories here: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, ".env"), filepath.Join(deep, "lnk")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	if !IsSecretPathResolvedWithin(nil, base, filepath.Join(deep, "lnk"), time.Hour) {
		t.Error("a link to .env at the end of 140 nested directories was not reported secret")
	}
}

// waitStuck waits until want lookups are left running: an abandoned walk ends on its own goroutine once its lookup
// returns. It sets no time limit of its own: only a lookup that never returns keeps it waiting, and go test's own
// limit then names it.
func waitStuck(t *testing.T, want int64) {
	t.Helper()
	for stuckLookups.Load() != want {
		time.Sleep(time.Millisecond)
	}
}

// A hung local path costs the first few calls their deadline and every later call nothing: abandoned lookups are
// bounded process-wide, and answering resumes when they finish.
func TestStuckLookupsAreBounded(t *testing.T) {
	waitStuck(t, 0)
	f := linuxFS().dir("/srv/proj")
	f.block = make(chan struct{})
	released := false
	release := func() {
		if !released {
			released = true
			close(f.block)
		}
	}
	t.Cleanup(release)
	mk := func(d time.Duration) *Canonicalizer {
		return newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Deadline: time.Now().Add(d)}, f.ops())
	}
	// Until maxStuckLookups lookups are left running: a call is also refused before any lookup when this goroutine
	// stalled past its deadline.
	for i := 0; stuckLookups.Load() < maxStuckLookups; i++ {
		if i == 1000 {
			t.Fatalf("only %d lookups were left running in 1,000 calls", stuckLookups.Load())
		}
		if got := mk(30 * time.Millisecond).Canonicalize("a"); got.Reason != ReasonDeadline {
			t.Fatalf("call %d: got %+v, want deadline", i, got)
		}
	}
	if n := stuckLookups.Load(); n != maxStuckLookups {
		t.Fatalf("stuck = %d, want %d", n, maxStuckLookups)
	}
	// Every later call is refused for the stuck lookups, before the clock is read: no lookup, and no walk on a
	// goroutine of its own, the only place a call waits for its deadline.
	before := f.lookupCount()
	for i := 0; i < 30; i++ {
		c := mk(30 * time.Millisecond)
		if got := c.Canonicalize("b"); got.Reason != ReasonDeadline || got.Detail != "lookups that passed their deadline are still stuck" || c.goWalks != 0 {
			t.Fatalf("later call %d: got %+v after %d walks on a goroutine, want the stuck lookups' refusal and none", i, got, c.goWalks)
		}
	}
	if n := stuckLookups.Load(); n != maxStuckLookups || f.lookupCount() != before {
		t.Fatalf("stuck = %d, lookups %d -> %d: a call started another lookup", n, before, f.lookupCount())
	}
	release()
	waitStuck(t, 0)
	if got := mk(time.Hour).Canonicalize("c"); !got.Understood() {
		t.Fatalf("after they finished: got %+v, want it resolved again", got)
	}
}

// After its deadline a Canonicalizer makes no more lookups, even in the goroutine it abandoned.
func TestNoLookupAfterTheDeadline(t *testing.T) {
	waitStuck(t, 0)
	f := linuxFS().dir("/srv/proj")
	f.delay = 20 * time.Millisecond
	path := "/srv/proj"
	for i := 0; i < 30; i++ {
		path += fmt.Sprintf("/c%d", i)
	}
	f.dir(path)
	c := newCanonicalizer(Options{GOOS: "linux", MaxLookups: 1000, Deadline: time.Now().Add(70 * time.Millisecond)}, f.ops())
	got := c.Canonicalize(path)
	if got.Reason != ReasonDeadline {
		t.Fatalf("got %+v, want deadline", got)
	}
	// The abandoned walk may finish the one lookup it started before the deadline, and starts no other: wait until it
	// has ended, then count.
	n := f.lookupCount()
	waitStuck(t, 0)
	if after := f.lookupCount(); after > n+1 {
		t.Fatalf("%d lookups when the deadline passed, %d when the abandoned walk ended: it went on", n, after)
	}
}

func TestDrvfsMountsAreLocal(t *testing.T) {
	// Lines of a real WSL /proc/self/mountinfo (the user id is the first user's).
	const wslDrive = `132 80 0:70 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/,cache=5,access=client,msize=65536,trans=fd,rfd=6,wfd=6`
	const wslDrivers = `77 80 0:34 / /usr/lib/wsl/drivers ro,nosuid,nodev,noatime - 9p drivers ro,aname=drivers;fmask=222;dmask=222,cache=5,access=client,msize=65536,trans=fd,rfd=8,wfd=8`
	// The same mount shape with a UNC path, and with no path at all.
	const drvfsUNC = `140 80 0:80 / /mnt/share rw,noatime - 9p \134\134example-host\134share rw,aname=drvfs;path=\\example-host\share;uid=1000;gid=1000,cache=5,access=client,msize=65536,trans=fd,rfd=6,wfd=6`
	const drvfsNoPath = `141 80 0:81 / /mnt/x rw,noatime - 9p x rw,aname=drvfs;uid=1000,cache=5,access=client,msize=65536,trans=fd,rfd=6,wfd=6`
	const otherAname = `142 80 0:82 / /mnt/y rw,noatime - 9p C:\134 rw,aname=other;path=C:\;uid=1000,cache=5,access=client,msize=65536,trans=fd,rfd=6,wfd=6`
	const nfs = `150 80 0:90 / /mnt/nas rw,noatime - nfs4 example-host:/export rw,vers=4.2`
	got := parseMountinfo([]byte(strings.Join([]string{wslDrive, wslDrivers, drvfsUNC, drvfsNoPath, otherAname, nfs}, "\n")))
	var points []string
	for _, m := range got {
		points = append(points, m.point)
	}
	want := "/usr/lib/wsl/drivers /mnt/share /mnt/x /mnt/y /mnt/nas"
	if strings.Join(points, " ") != want {
		t.Fatalf("network mounts = %v, want %s (/mnt/c is a Windows drive, local)", points, want)
	}
}
