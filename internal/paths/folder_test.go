package paths

import "testing"

// TestFolderSpellsACdTargetAsTheResolverDoes: a cd target is read with the resolver's own spelling, so the Git Bash,
// Cygwin and WSL drive forms, backslashes and mixed separators land on the same folder as a path does.
func TestFolderSpellsACdTargetAsTheResolverDoes(t *testing.T) {
	cases := []struct {
		goos, cwd, home, p, want string
		ok                       bool
	}{
		{"windows", `C:\work\repo`, `C:\profiles\u`, "src", "C:/work/repo/src", true},
		{"windows", `C:\work\repo`, "", "/c/work/data", "c:/work/data", true},
		{"windows", `C:\work\repo`, "", "/cygdrive/c/work/data", "c:/work/data", true},
		{"windows", `C:\work\repo`, "", "/mnt/c/work/data", "c:/work/data", true},
		{"windows", `C:\work\repo`, "", `..\data`, "C:/work/data", true},
		{"windows", `C:\work\repo`, "", `../data\approvals`, "C:/work/data/approvals", true},
		{"windows", `C:\work\repo`, "", `\work\data`, "C:/work/data", true},
		{"windows", `C:\work\repo`, "", `D:\`, "D:/", true},
		{"windows", `C:\work\repo`, "", `..\..\..`, "C:/", true},
		{"windows", `C:\work\repo`, `C:\profiles\u`, `~\proj`, "C:/profiles/u/proj", true},
		{"windows", `C:\work\repo`, "", "D:x", "", false},                   // the current folder of drive D
		{"windows", `C:\work\repo`, "", "HKLM:/x", "", false},               // a provider path
		{"windows", `C:\work\repo`, `C:\profiles\u`, "~other/x", "", false}, // another user's home
		{"linux", "/work/repo", "/var/u", "../data", "/work/data", true},
		{"linux", "/work/repo", "/var/u", "/c/work", "/c/work", true}, // only Windows reads the drive forms
		{"linux", "/work/repo", "/var/u", "~", "/var/u", true},
		{"linux", "/work/repo", "", "a/./b/../c", "/work/repo/a/c", true},
		{"linux", "", "", "x", "", false}, // no working directory
	}
	for _, c := range cases {
		cz := newCanonicalizer(Options{GOOS: c.goos, Cwd: c.cwd, Home: c.home}, fsOps{})
		got, ok := cz.Folder(c.p)
		if ok != c.ok || got != c.want {
			t.Errorf("%s Folder(%q) from %q = %q, %v; want %q, %v", c.goos, c.p, c.cwd, got, ok, c.want, c.ok)
		}
	}
}
