package paths

import (
	"strings"
	"testing"
)

// comparableForTest is a path spelled without any lookup: the lexical form the resolver starts from.
func comparableForTest(p, goos string) string {
	sp, prob := spellRaw(p, goos)
	if prob != nil {
		return p
	}
	out := sp.join()
	if foldsCase(goos) {
		out = strings.ToLower(out)
	}
	return out
}

func TestSpellingWithoutLookups(t *testing.T) {
	for _, c := range []struct{ goos, in, want string }{
		{"windows", `D:\work\proj\.opskit`, "d:/work/proj/.opskit"},
		{"windows", `/d/work/proj/.opskit/`, "d:/work/proj/.opskit"},
		{"windows", `/d`, "d:"},
		{"windows", `/cygdrive/d/work/proj`, "d:/work/proj"},
		{"windows", `//d/work/proj`, "d:/work/proj"},
		{"windows", `/mnt/d/work/proj`, "d:/work/proj"},
		{"windows", `\\?\D:\work\proj\.opskit\x`, "d:/work/proj/.opskit/x"},
		{"windows", `\\.\D:\work\proj`, "d:/work/proj"},
		{"windows", `\\?\UNC\host\share\x`, "//host/share/x"},
		{"windows", `\\host\share\x`, "//host/share/x"},
		{"windows", `D:/work//proj/./.opskit/..`, "d:/work/proj/.opskit/.."},
		{"linux", `/d/work/proj/.opskit`, "/d/work/proj/.opskit"},
		{"linux", `/mnt/d/work`, "/mnt/d/work"},
		{"linux", `/srv/proj//.opskit/./x/`, "/srv/proj/.opskit/x"},
		{"linux", `a\b`, `a\b`},
		{"darwin", `/Volumes/Work/.opskit`, "/volumes/work/.opskit"},
		{"linux", ``, ``},
		{"linux", `./`, `.`},
	} {
		if got := comparableForTest(c.in, c.goos); got != c.want {
			t.Errorf("comparableForTest(%q, %s) = %q, want %q", c.in, c.goos, got, c.want)
		}
	}
}

// Every spelling of one Windows directory resolves to the same comparable path as the plain form.
func TestSpellingsOfOneWindowsPathAgree(t *testing.T) {
	const want = "d:/work/proj/.opskit/override"
	for _, in := range []string{
		`D:\work\proj\.opskit\override`,
		`d:/work/proj/.opskit/override`,
		`D:\work\\proj\.\.opskit\override`,
		`/d/work/proj/.opskit/override`,
		`/cygdrive/d/work/proj/.opskit/override`,
		`//d/work/proj/.opskit/override`,
		`/mnt/d/work/proj/.opskit/override`,
		`\\?\D:\work\proj\.opskit\override`,
		`\\.\D:\work\proj\.opskit\override`,
		`/??/D:/work/proj/.opskit/override`,
		`.opskit\override`,
		`..\proj\.opskit\override`,
		`\work\proj\.opskit\override`,
	} {
		c := newCanonicalizer(Options{GOOS: "windows", Cwd: `D:\work\proj`}, newFakeFS(true).ops())
		got := c.Canonicalize(in)
		if !got.Understood() || got.Path != want {
			t.Errorf("Canonicalize(%q) = %+v, want %q", in, got, want)
		}
	}
}

// Trailing dots and spaces name the same Windows directory; on Linux they name different ones.
func TestWindowsTrailingDotsAndSpaces(t *testing.T) {
	spellings := []string{`.opskit.`, `.opskit .`, `.opskit...`, `.opskit . .`, `.opskit .\x`, `.opskit .` + "/x", `.opskit::$DATA\x`, `.OPSKIT.\X`}
	win := newCanonicalizer(Options{GOOS: "windows", Cwd: `D:\work\proj`}, newFakeFS(true).ops())
	plain := win.Canonicalize(`.opskit`)
	plainX := win.Canonicalize(`.opskit\x`)
	for _, in := range spellings {
		want := plain.Path
		if strings.HasSuffix(strings.ToLower(in), "x") {
			want = plainX.Path
		}
		if got := win.Canonicalize(in); !got.Understood() || got.Path != want {
			t.Errorf("windows: Canonicalize(%q) = %+v, want %q", in, got, want)
		}
	}
	lin := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj"}, newFakeFS(false).ops())
	linPlain := lin.Canonicalize(`.opskit`)
	for _, in := range []string{`.opskit.`, `.opskit .`, `.opskit::$DATA`} {
		got := lin.Canonicalize(in)
		if !got.Understood() || got.Path != "/srv/proj/"+in || got.Path == linPlain.Path {
			t.Errorf("linux: Canonicalize(%q) = %+v, want it unchanged and different from %q", in, got, linPlain.Path)
		}
	}
	// \\?\ leaves names alone: the trailing dot is part of the name.
	v := win.Canonicalize(`\\?\D:\work\proj\.opskit.`)
	if !v.Understood() || v.Path != "d:/work/proj/.opskit." {
		t.Errorf("verbatim: got %+v, want the dot kept", v)
	}
}

func TestWindowsNamesNotUnderstood(t *testing.T) {
	win := newCanonicalizer(Options{GOOS: "windows", Cwd: `D:\work\proj`}, newFakeFS(true).ops())
	for in, why := range map[string]string{
		`.opskit:stream`:             "alternate data stream",
		`.opskit::$INDEX_ALLOCATION`: "other stream type",
		`a\...\b`:                    "only dots",
		`a\ \b`:                      "only a space",
		`D:relative`:                 "drive-relative",
		`\\.\pipe\x`:                 "device path",
		`\\?\Volume{1234}\x`:         "volume GUID",
		`///x`:                       "three slashes",
		"a\x00b":                     "NUL",
		``:                           "empty",
	} {
		got := win.Canonicalize(in)
		if got.Understood() {
			t.Errorf("Canonicalize(%q) (%s) = %q, want not understood", in, why, got.Path)
		}
		if got.Lexical == "" && in != "" {
			t.Errorf("Canonicalize(%q) gave no lexical spelling", in)
		}
	}
}

func TestShortNameExpansionIsCounted(t *testing.T) {
	f := newFakeFS(true).dir(`c:/Program Files/x`)
	c := newCanonicalizer(Options{GOOS: "windows"}, f.ops())
	got := c.Canonicalize(`C:\PROGRA~1\x`)
	if !got.Understood() || got.Path != "c:/program files/x" {
		t.Fatalf("got %+v, want c:/program files/x", got)
	}
	if len(f.longs) != 1 {
		t.Fatalf("an 8.3 name cost %d long-name lookups, want 1", len(f.longs))
	}
	// Counted: lstat of c:/progra~1 would be 2 lookups with the lstat; the cap of 1 refuses the second.
	f2 := newFakeFS(true).dir(`c:/Program Files/x`)
	c2 := newCanonicalizer(Options{GOOS: "windows", MaxLookups: 1}, f2.ops())
	if got := c2.Canonicalize(`C:\PROGRA~1\x`); got.Reason != ReasonBudget {
		t.Fatalf("with a cap of 1 got %+v, want budget", got)
	}
	// A shape that is not a short name of any file keeps its name.
	f3 := newFakeFS(true).dir(`c:/work`)
	got = newCanonicalizer(Options{GOOS: "windows"}, f3.ops()).Canonicalize(`C:\work\notes~1.txt`)
	if !got.Understood() || got.Path != "c:/work/notes~1.txt" {
		t.Fatalf("got %+v, want the name kept", got)
	}
	// No long-name facility on the platform: not understood.
	ops := newFakeFS(true).ops()
	ops.longName = nil
	if got := newCanonicalizer(Options{GOOS: "windows"}, ops).Canonicalize(`C:\PROGRA~1`); got.Reason != ReasonName {
		t.Fatalf("got %+v, want name-rule", got)
	}
}

func TestCaseFoldingPerOS(t *testing.T) {
	for _, c := range []struct {
		goos, in, want string
	}{
		{"windows", `D:\Work\Proj\.OpsKit`, "d:/work/proj/.opskit"},
		{"darwin", `/Work/Proj/.OpsKit`, "/work/proj/.opskit"},
		{"linux", `/Work/Proj/.OpsKit`, "/Work/Proj/.OpsKit"},
	} {
		got := newCanonicalizer(Options{GOOS: c.goos}, newFakeFS(c.goos == "windows").ops()).Canonicalize(c.in)
		if !got.Understood() || got.Path != c.want {
			t.Errorf("%s: Canonicalize(%q) = %+v, want %q", c.goos, c.in, got, c.want)
		}
	}
}

func TestTilde(t *testing.T) {
	c := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj", Home: "/srv/home"}, newFakeFS(false).ops())
	for in, want := range map[string]string{
		`~`:         "/srv/home",
		`~/.opskit`: "/srv/home/.opskit",
		`a/~/b`:     "/srv/proj/a/~/b",
		// Variables are the shell walk's business: a file may be named "$HOME", and here it is.
		`$HOME/x`:   "/srv/proj/$HOME/x",
		`${HOME}/x`: "/srv/proj/${HOME}/x",
		`a/$n/b`:    "/srv/proj/a/$n/b",
	} {
		if got := c.Canonicalize(in); !got.Understood() || got.Path != want {
			t.Errorf("Canonicalize(%q) = %+v, want %q", in, got, want)
		}
	}
	if got := c.Canonicalize(`~other/x`); got.Reason != ReasonSyntax {
		t.Errorf("~other/x: got %+v, want syntax", got)
	}
	noHome := newCanonicalizer(Options{GOOS: "linux", Cwd: "/srv/proj"}, newFakeFS(false).ops())
	if got := noHome.Canonicalize(`~/x`); got.Reason != ReasonSyntax {
		t.Errorf("tilde with no home: got %+v, want syntax", got)
	}
	if got := noHome.Canonicalize(`~x/y`); !got.Understood() || got.Path != "/srv/proj/~x/y" {
		t.Errorf("~x/y with no home: got %+v, want a relative name", got)
	}
	win := newCanonicalizer(Options{GOOS: "windows", Cwd: `D:\work`, Home: `D:\profile`}, newFakeFS(true).ops())
	if got := win.Canonicalize(`~\.opskit`); !got.Understood() || got.Path != "d:/profile/.opskit" {
		t.Errorf("windows ~\\: got %+v", got)
	}
}

func TestRelativePathNeedsAWorkingDirectory(t *testing.T) {
	c := newCanonicalizer(Options{GOOS: "linux"}, newFakeFS(false).ops())
	if got := c.Canonicalize("a/b"); got.Reason != ReasonSyntax {
		t.Errorf("got %+v, want syntax", got)
	}
	if got := c.Canonicalize("/a/b"); !got.Understood() {
		t.Errorf("absolute path with no cwd: %+v", got)
	}
	bad := newCanonicalizer(Options{GOOS: "linux", Cwd: "rel/dir"}, newFakeFS(false).ops())
	if got := bad.Canonicalize("a"); got.Reason != ReasonSyntax {
		t.Errorf("relative cwd: got %+v, want syntax", got)
	}
}
