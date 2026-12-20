package policy

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// A call's cd chain is followed: each cd, pushd or Set-Location whose target can be read moves the folders the
// next commands may run in, and a relative path is judged in each of them, as its absolute form would be. A cd
// that may fail leaves the folder it started in among them; a command after "cd x &&" runs only in x. A target
// that cannot be read (a variable, "cd -" before any known folder, more folders than maxCwds) makes the folder not
// known: the guard then also judges relative names by their text, as before (judgeWrite), and a destructive-fs
// refusal names the folder as not known.

// maxCwds is the most folders a call's commands are followed in; past it the folder counts as not known.
const maxCwds = 16

// unknownFolder stands for a folder a cd chain went to that cannot be named, in a destructive-fs action key.
const unknownFolder = "(unknown)"

// cwdSet is the folders a command may run in: absolute, with forward slashes. lost: a folder that is not known too.
type cwdSet struct {
	dirs []string
	lost bool
}

func (c *cwdSet) add(d string) {
	for _, have := range c.dirs {
		if foldPath(have) == foldPath(d) {
			return
		}
	}
	if len(c.dirs) >= maxCwds {
		c.lost = true
		return
	}
	c.dirs = append(c.dirs, d)
}

func (c *cwdSet) merge(o *cwdSet) {
	for _, d := range o.dirs {
		c.add(d)
	}
	c.lost = c.lost || o.lost
}

func (c *cwdSet) clone() *cwdSet {
	return &cwdSet{dirs: append([]string(nil), c.dirs...), lost: c.lost}
}

// slashDir is d with forward slashes and no trailing slash (a root keeps its own).
func slashDir(d string) string {
	d = strings.ReplaceAll(d, `\`, "/")
	if t := strings.TrimRight(d, "/"); t != "" && !(len(t) == 2 && t[1] == ':') {
		return t
	}
	return d
}

// cwdNow is the folders the current command may run in: the call's own folder until a cd moved it.
func (s *scan) cwdNow(baseDir string) *cwdSet {
	if s.cwd == nil {
		return &cwdSet{dirs: []string{slashDir(baseDir)}}
	}
	return s.cwd
}

// cdTarget is the folder a cd, pushd or Set-Location names: "" for none (home), and back=true for one that goes
// back to a folder the chain was in before (cd -, popd, Pop-Location, pushd with no folder or a +N / -N).
func cdTarget(norm string, args []string) (target string, back bool) {
	if norm == "popd" || norm == "pop-location" {
		return "", true
	}
	flags := true
	for _, a := range args {
		switch {
		case flags && a == "--":
			flags = false
		case a == "-" || a == "+":
			return "", true
		case flags && strings.HasPrefix(a, "-"):
			if norm == "pushd" && len(a) > 1 && a[1] >= '0' && a[1] <= '9' {
				return "", true
			}
		case norm == "pushd" && strings.HasPrefix(a, "+"):
			return "", true
		default:
			return a, false
		}
	}
	return "", norm == "pushd"
}

// cdJoin is the folder that cd target leads to from dir, ok=false when it cannot be named from the text: a
// variable, another user's home, a drive's own current folder (C:, C:x) or a provider path (HKLM:).
func cdJoin(dir, target string) (string, bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		t = "~"
	}
	t = homeRelative(t)
	if strings.ContainsAny(t, "$%`") {
		return "", false
	}
	if i := strings.IndexByte(t, ':'); i >= 0 && !(i == 1 && len(t) > 2 && (t[2] == '/' || t[2] == '\\')) {
		return "", false
	}
	if strings.HasPrefix(t, "~") {
		rest := t[1:]
		if rest != "" && rest[0] != '/' && rest[0] != '\\' {
			return "", false // ~user
		}
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", false
		}
		dir, t = slashDir(home), "."+rest
	}
	t = strings.ReplaceAll(t, `\`, "/")
	if !isAbsAnyOS(t) {
		t = slashDir(dir) + "/" + t
	}
	unc := strings.HasPrefix(t, "//")
	t = path.Clean(t)
	if unc && !strings.HasPrefix(t, "//") {
		t = "/" + t
	}
	return slashDir(t), true
}

// moveCwd follows one cd, pushd or Set-Location: the folders the next command may run in are where it leads from
// each folder this one may run in, and (should it fail) those folders themselves.
func (s *scan) moveCwd(norm string, args []string, baseDir string) {
	cur := s.cwdNow(baseDir).clone()
	if s.cwdSeen == nil {
		s.cwdSeen = cur.clone()
	}
	target, back := cdTarget(norm, args)
	next := &cwdSet{}
	if back {
		next = s.cwdSeen.clone()
	} else {
		for _, d := range cur.dirs {
			if to, ok := cdJoin(d, target); ok {
				next.add(to)
			} else {
				next.lost = true
			}
		}
		if cur.lost {
			// From a folder that is not known, only an absolute target (or home) leads somewhere known.
			if to, ok := cdJoin("", target); ok && (strings.TrimSpace(target) == "" || isAbsAnyOS(strings.ReplaceAll(homeRelative(strings.TrimSpace(target)), `\`, "/"))) {
				next.add(to)
			} else {
				next.lost = true
			}
		}
	}
	s.cwdSeen.merge(next)
	s.cwdOK = next.clone()
	cur.merge(next)
	s.cwd = cur
}

// cdLeft is called after the left side of "x && y": when x was a cd, y runs only where it led.
func (s *scan) cdLeft() {
	if s.cwdOK != nil {
		s.cwd = s.cwdOK.clone()
	}
}

// cwdPlace is one folder a command is judged in. lost: the folder is not known (dir is the call's own folder).
type cwdPlace struct {
	dir  string
	lost bool
}

// places are the folders the current command may run in.
func (s *scan) places(baseDir string) []cwdPlace {
	if s.cwd == nil {
		return []cwdPlace{{dir: baseDir}}
	}
	out := make([]cwdPlace, 0, len(s.cwd.dirs)+1)
	for _, d := range s.cwd.dirs {
		out = append(out, cwdPlace{dir: d})
	}
	if s.cwd.lost {
		out = append(out, cwdPlace{dir: baseDir, lost: true})
	}
	return out
}

// atGuardPlaces runs fn once in each folder a guard check judges the current command in: first as the guard always
// judged a call whose cd chain cannot be read (relative names by their text), then in each folder the chain is
// known to lead to. A call with no cd is judged once, in its own folder.
func (s *scan) atGuardPlaces(baseDir string, fn func(dir string)) {
	if s.cwd == nil {
		fn(baseDir)
		return
	}
	prev := s.at
	defer func() { s.at = prev }()
	s.at = &cwdPlace{dir: baseDir, lost: true}
	fn(baseDir)
	for _, d := range s.cwd.dirs {
		s.at = &cwdPlace{dir: d}
		fn(d)
	}
}

// placedTarget is the action-key spelling of a destructive-fs target judged in folder pl: the target as written
// in the call's own folder, and for a relative target elsewhere the path from the call's own folder to it, so an
// override for a delete in one folder never releases the same text in another. In a folder that is not known it is
// marked as such.
func placedTarget(baseDir string, pl cwdPlace, target string) string {
	t := strings.TrimSpace(target)
	if isAbsAnyOS(strings.ReplaceAll(homeRelative(t), `\`, "/")) || strings.ContainsAny(t, "$%") || t == "" {
		return target
	}
	if pl.lost {
		return unknownFolder + "/" + strings.ReplaceAll(t, `\`, "/")
	}
	if foldPath(slashDir(pl.dir)) == foldPath(slashDir(baseDir)) {
		return target
	}
	full, _ := cdJoin(pl.dir, t)
	if rel, err := filepath.Rel(filepath.FromSlash(slashDir(baseDir)), filepath.FromSlash(full)); err == nil {
		return filepath.ToSlash(rel)
	}
	return full
}
