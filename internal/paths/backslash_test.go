package paths

import "testing"

// TestBackslashSeparatesOnEverySystem: with Options.Backslash (PowerShell's spelling) "\" separates names as "/"
// does on Linux and macOS too, for a cd target (Folder) and for a path (Canonicalize's lexical form); without it a
// POSIX spelling keeps "\" inside the name, as bash does.
func TestBackslashSeparatesOnEverySystem(t *testing.T) {
	cases := []struct {
		goos      string
		backslash bool
		p, want   string
		lex       string // the lexical form, when it differs from want: it keeps ".."
	}{
		{"linux", true, `.\data`, "/work/repo/data", ""},
		{"linux", true, `..\data\approvals`, "/work/data/approvals", "/work/repo/../data/approvals"},
		{"linux", true, `\work\data`, "/work/data", ""},
		{"linux", true, `/work/data\approvals`, "/work/data/approvals", ""},
		{"linux", true, `~\proj`, "/var/u/proj", ""},
		{"darwin", true, `..\data`, "/work/data", "/work/repo/../data"},
		{"linux", false, `.\data`, `/work/repo/.\data`, ""},
		{"darwin", false, `..\data`, `/work/repo/..\data`, ""},
	}
	for _, c := range cases {
		cz := newCanonicalizer(Options{GOOS: c.goos, Backslash: c.backslash, Cwd: "/work/repo", Home: "/var/u"}, fsOps{})
		if got, ok := cz.Folder(c.p); !ok || got != c.want {
			t.Errorf("%s backslash=%v Folder(%q) = %q, %v; want %q", c.goos, c.backslash, c.p, got, ok, c.want)
		}
		lex := c.want
		if c.lex != "" {
			lex = c.lex
		}
		if got := cz.lexical(c.p); got != lex {
			t.Errorf("%s backslash=%v lexical(%q) = %q; want %q", c.goos, c.backslash, c.p, got, lex)
		}
	}
}
