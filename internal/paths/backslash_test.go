package paths

import "testing"

// TestBackslashSeparatesOnEverySystem: with Options.Backslash (PowerShell's spelling) "\" separates names as "/"
// does on Linux and macOS too; without it a POSIX spelling keeps "\" inside the name, as bash does. The lexical
// form is the spelling every resolution starts from.
func TestBackslashSeparatesOnEverySystem(t *testing.T) {
	cases := []struct {
		goos      string
		backslash bool
		p, want   string
	}{
		{"linux", true, `.\data`, "/work/repo/data"},
		{"linux", true, `..\data\approvals`, "/work/repo/../data/approvals"},
		{"linux", true, `\work\data`, "/work/data"},
		{"linux", true, `/work/data\approvals`, "/work/data/approvals"},
		{"linux", true, `~\proj`, "/var/u/proj"},
		{"darwin", true, `..\data`, "/work/repo/../data"},
		{"linux", false, `.\data`, `/work/repo/.\data`},
		{"darwin", false, `..\data`, `/work/repo/..\data`},
		{"windows", false, `C:\work\data\approvals`, "c:/work/data/approvals"},
	}
	for _, c := range cases {
		cwd := "/work/repo"
		if c.goos == "windows" {
			cwd = `C:\work\repo`
		}
		cz := newCanonicalizer(Options{GOOS: c.goos, Backslash: c.backslash, Cwd: cwd, Home: "/var/u"}, fsOps{})
		if got := cz.lexical(c.p); got != c.want {
			t.Errorf("%s backslash=%v lexical(%q) = %q; want %q", c.goos, c.backslash, c.p, got, c.want)
		}
	}
}
