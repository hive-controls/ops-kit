package policy

import (
	"path/filepath"
	"strings"
)

// The folders a command text runs in.
//
// The reading the floor has always made comes first and is never skipped: every command is judged in the text's own
// folder, with a relative path after a cd judged by its text (s.at == ""). Following the folders only adds to it:
// once the text runs a cd, pushd, chdir or Set-Location, the guard checks and destructive-fs judge every later
// command again in each folder the text may have moved to, as its absolute form would be.
//
// Followed exactly:
//   - a cd that is a statement of the text's own top level (bash: a simple command of the text's list or of an
//     "&&" / "||" chain of it, not negated, not in the background, not in a pipeline, not behind a wrapper such as
//     builtin or command; PowerShell: a statement of the text's own script that is one command), whose target the
//     text spells out: from each folder the shell may be in, to that target, spelled by the path resolver
//     (paths.Canonicalizer.Folder, the same spelling every path of the floor gets). The cd may fail, so the folders
//     it started from stay among them;
//   - bash "x && y" where x is such a cd, or an "&&" chain that ends in one: y runs only where that cd led;
//   - a bash subshell, command substitution, process substitution or background statement: after it the shell is
//     where it was before.
//
// Everything else that holds a cd is a step not followed for certain, and from then on every later command is
// judged in every folder seen so far in the text, the text's own folder first (the set only grows):
//   - a cd inside if, case, a loop, a group, a function body, a pipeline, a background or negated statement, a
//     nested shell or eval, or behind a wrapper (bash), or in a nested script block or a pipeline (PowerShell);
//     a target the text spells out is still joined, from each folder the shell may be in;
//   - a target that is not spelled out: a variable, a substitution, a glob, "-", a pop, a pushd with no folder or a
//     stack index, a Set-Location parameter other than -Path, -LiteralPath, -StackName and -PassThru;
//   - every cd once the text defines a function or an alias named cd, pushd, popd, chdir, builtin or command (or a
//     PowerShell location command), sets cdable_vars or physical cd, or assigns CDPATH, HOME, OLDPWD or PWD: the
//     values it assigns join the folders seen, and a target the text spells out is joined from every folder seen.
//
// What the text does not show is not followed: a function or an alias's cd joined where the text defines it, not
// where it calls it; a while or until loop's cd repeated past the one pass the walk reads; a script or a program
// that changes the folder; CDPATH in the shell's own environment (SECURITY.md).
//
// The folders seen are capped at maxCwds. Past it the call is refused as analysis-budget, never judged by its text
// alone. Each command judged in a further folder is charged to the analysis budget (ADR-0009 Decision 6), so a text
// that multiplies the work ends as analysis-budget too.

// maxCwds is the most folders one text is followed in. Ordinary chains need one folder per distinct cd target plus
// the text's own folder: "cd a && make && cd ../b && make" needs 3. A cd that may fail keeps the folders it started
// from, so a ";" chain of relative cds can double them at each step; a loop over subshells adds one per item.
const maxCwds = 64

// cwdTrack follows one command text's folders (nil until its first cd). Folders are absolute, as
// paths.Canonicalizer.Folder spells them.
type cwdTrack struct {
	start  string          // the text's own folder
	seen   []string        // every folder the text may have been in, start first
	seenAt map[string]bool // seen, by foldPath
	cur    []string        // where the shell may be now
	wide   bool            // a step was not followed for certain: commands are judged in every folder seen
	over   bool            // past maxCwds: the call is refused
	last   any             // the call of the last cd followed exactly (bash), for "&&"
	lastTo []string        // where it led
}

// judged are the folders a command is judged in besides the text's own reading.
func (t *cwdTrack) judged() []string {
	if t.wide {
		return t.seen
	}
	return t.cur
}

// cdShadows are names whose definition in the text changes what a cd does; cdVars are the variables a cd reads.
var (
	cdShadows = map[string]bool{"cd": true, "pushd": true, "popd": true, "chdir": true, "builtin": true, "command": true,
		"sl": true, "set-location": true, "push-location": true, "pop-location": true}
	cdVars = map[string]bool{"CDPATH": true, "HOME": true, "OLDPWD": true, "PWD": true}
)

// startCwd resets the folders for a text of the call: each starts in the call's own folder.
func (s *scan) startCwd() {
	s.tr, s.cdDirect, s.cdNoExact, s.cdPending = nil, nil, false, nil
}

// track is the text's folder tracker, made at its first cd; nil when folders are not followed or the text's own
// folder cannot be spelled.
func (s *scan) track(baseDir string) *cwdTrack {
	if s.tr != nil || s.noCwdTracking || strings.TrimSpace(baseDir) == "" {
		return s.tr
	}
	start, ok := s.canon(baseDir).Folder(".")
	if !ok {
		return nil
	}
	s.tr = &cwdTrack{start: start, seenAt: map[string]bool{}, cur: []string{start}}
	s.cdSee(start)
	s.cdSeePending()
	return s.tr
}

// cdSee adds folder f to the folders seen; false once there are more than maxCwds, when the call is refused.
func (s *scan) cdSee(f string) bool {
	tr := s.tr
	k := foldPath(f)
	if tr.seenAt[k] {
		return true
	}
	if len(tr.seen) >= maxCwds {
		tr.over = true
		s.outOfBudget()
		return false
	}
	tr.seenAt[k] = true
	tr.seen = append(tr.seen, f)
	return true
}

// cdVar records an assignment to a variable a cd reads: no cd is followed exactly after it, and a value the text
// spells out joins the folders seen (CDPATH: each of its entries).
func (s *scan) cdVar(name, value string, known bool) {
	if !cdVars[name] {
		return
	}
	s.cdNoExact = true
	if !known || strings.TrimSpace(value) == "" {
		return
	}
	s.cdPending = append(s.cdPending, value)
	if name == "CDPATH" {
		s.cdPending = append(s.cdPending, strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ';' })...)
	}
	if s.tr != nil {
		s.cdSeePending()
	}
}

// cdShadow records a definition of a name in cdShadows.
func (s *scan) cdShadow(name string) {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexByte(n, ':'); i >= 0 { // PowerShell scopes: global:cd
		n = n[i+1:]
	}
	if cdShadows[n] {
		s.cdNoExact = true
	}
}

// cdRedefined notes a command that changes what a later cd does: an alias, a disabled builtin or an alias: drive
// item of a name in cdShadows; shopt cdable_vars; set -P or -o physical; a command that sets or unsets a variable of
// cdVars (read, unset, printf -v and the like), and the variables the command is given (env HOME=...).
func (s *scan) cdRedefined(norm string, args []string, assigns map[string]string, baseDir string) {
	for k, v := range assigns {
		s.cdVar(k, v, true)
	}
	switch norm {
	case "alias", "set-alias", "new-alias", "sal", "nal", "enable":
		for _, a := range args {
			name, value, _ := strings.Cut(a, "=")
			s.cdShadow(name)
			// An alias that runs a cd (alias go='cd /x'): its folder is a folder the text may be in.
			if f := strings.Fields(value); norm == "alias" && len(f) > 0 && cwdCommands[normalizeCommandName(f[0])] {
				if tr := s.track(baseDir); tr != nil {
					tr.wide = true
					if len(f) > 1 {
						s.cdPending = append(s.cdPending, f[len(f)-1])
						s.cdSeePending()
					}
				}
			}
		}
	case "shopt", "set":
		for _, a := range args {
			if a == "cdable_vars" || a == "physical" || norm == "set" && len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'P') {
				s.cdNoExact = true
			}
		}
	case "read", "unset", "printf", "mapfile", "readarray", "getopts", "export", "declare", "typeset", "local", "readonly":
		for _, a := range args {
			if name, _, _ := strings.Cut(a, "="); cdVars[name] {
				s.cdVar(name, "", false)
			}
		}
	case "set-item", "new-item", "remove-item", "rename-item", "copy-item", "move-item":
		for _, a := range args {
			if l := strings.ToLower(strings.TrimSpace(a)); strings.HasPrefix(l, "alias:") {
				s.cdShadow(strings.TrimLeft(l[len("alias:"):], `\/`))
			}
		}
	}
}

func (s *scan) cdSeePending() {
	tr := s.tr
	for _, v := range s.cdPending {
		for _, d := range append([]string(nil), tr.cur...) {
			if f, ok := s.canon(d).Folder(v); ok && !s.cdSee(f) {
				return
			}
		}
	}
	s.cdPending = nil
}

// moveCwd follows one cd. call is the bash call or the PowerShell element that is a statement of the text's own top
// level, nil for any other.
func (s *scan) moveCwd(norm string, args []string, argOK []bool, call any, baseDir string) {
	tr := s.track(baseDir)
	if tr == nil || tr.over {
		return
	}
	target, readable := cdTarget(norm, args, argOK)
	exact := call != nil && readable && !s.cdNoExact
	tr.last, tr.lastTo = nil, nil
	if !exact {
		tr.wide = true
	}
	if !readable {
		tr.cur = append([]string(nil), tr.seen...)
		return
	}
	from := tr.cur
	if s.cdNoExact {
		from = append(append([]string(nil), tr.cur...), tr.seen...)
	}
	var to []string
	toAt := map[string]bool{}
	for _, d := range from {
		f, ok := s.canon(d).Folder(target)
		if !ok { // not a folder that can be named from here
			tr.wide = true
			tr.cur = append([]string(nil), tr.seen...)
			return
		}
		if !s.cdSee(f) {
			return
		}
		if k := foldPath(f); !toAt[k] {
			toAt[k] = true
			to = append(to, f)
		}
	}
	if s.cdNoExact {
		tr.cur = append([]string(nil), tr.seen...)
		return
	}
	tr.cur = unionFolders(tr.cur, to)
	if exact {
		tr.last, tr.lastTo = call, to
	}
}

func unionFolders(a, b []string) []string {
	out := append([]string(nil), a...)
	have := map[string]bool{}
	for _, d := range a {
		have[foldPath(d)] = true
	}
	for _, d := range b {
		if k := foldPath(d); !have[k] {
			have[k] = true
			out = append(out, d)
		}
	}
	return out
}

// cdTarget is the folder a cd names and whether the text spells it out. Bash cd and chdir, and cmd.exe cd: one
// folder (none is home), after "-L" or "--"; "cd /d folder" is cmd.exe's (bash refuses two folders). pushd: one
// folder. PowerShell's Set-Location and Push-Location bind -Path, -LiteralPath or the first word to the folder,
// -StackName to a stack's name, -PassThru to nothing.
func cdTarget(norm string, args []string, argOK []bool) (string, bool) {
	at := -1
	switch norm {
	case "popd", "pop-location":
		return "", false
	case "set-location", "push-location":
		var ok bool
		if at, ok = psLocationTarget(args); !ok {
			return "", false
		}
	default:
		if (norm == "cd" || norm == "chdir") && len(args) == 2 && strings.EqualFold(args[0], "/d") {
			at = 1
			break
		}
		flags := true
		for i, a := range args {
			switch {
			case flags && a == "--":
				flags = false
			case flags && a == "-L":
			case a == "-" || flags && strings.HasPrefix(a, "-") || norm == "pushd" && strings.HasPrefix(a, "+"):
				return "", false // back, a stack index, -P, -e, -n: not followed
			case at >= 0:
				return "", false // two folders: the cd fails
			default:
				at = i
			}
		}
	}
	if at < 0 {
		if norm == "cd" || norm == "chdir" {
			return "~", true
		}
		return "", false
	}
	t := strings.TrimSpace(args[at])
	if at < len(argOK) && !argOK[at] || t == "" || strings.ContainsAny(t, "$%`*?[") {
		return "", false
	}
	return t, true
}

// psLocationTarget is the index of the folder Set-Location or Push-Location is given (as psArgs spells its words:
// "-name" then the value), -1 for none; ok is false for a word it does not read.
func psLocationTarget(args []string) (at int, ok bool) {
	at = -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			p := strings.ToLower(a[1:])
			switch {
			case len(p) >= 3 && strings.HasPrefix("path", p), strings.HasPrefix("literalpath", p), p == "lp", p == "pspath":
				if at >= 0 || i+1 >= len(args) {
					return -1, false
				}
				i++
				at = i
			case strings.HasPrefix("stackname", p):
				i++
			case len(p) >= 3 && strings.HasPrefix("passthru", p), strings.HasPrefix("verbose", p), strings.HasPrefix("debug", p):
			default:
				return -1, false
			}
			continue
		}
		if a == "-" || a == "+" || at >= 0 {
			return -1, false
		}
		at = i
	}
	return at, at >= 0
}

// cdLed is where the shell may be after bash "x && ...": only where x's last command led, when that was a cd
// followed exactly (an "&&" chain ends in its right side).
func (s *scan) cdLed(x any) {
	if s.tr != nil && s.tr.last != nil && x == s.tr.last {
		s.tr.cur = append([]string(nil), s.tr.lastTo...)
	}
}

// cdSaved is where the shell is, to come back to after a subshell (nil: the text's own folder).
func (s *scan) cdSaved() []string {
	if s.tr == nil {
		return nil
	}
	return append([]string(nil), s.tr.cur...)
}

// cdBack puts the shell back where cdSaved found it.
func (s *scan) cdBack(saved []string) {
	if s.tr == nil {
		return
	}
	if saved == nil {
		saved = []string{s.tr.start}
	}
	s.tr.cur = saved
}

// cdJoin adds the folders saved to where the shell may be: what follows "x && y" may run where x stopped.
func (s *scan) cdJoin(saved []string) {
	if s.tr != nil && saved != nil {
		s.tr.cur = unionFolders(s.tr.cur, saved)
	}
}

// atPlaces runs fn in the text's own reading (s.at "", action keys as written), then in each folder its cd chain
// may have led to (s.at that folder, action keys from the text's own folder, placedTarget), each further folder
// charged to the analysis budget for a command of words words.
func (s *scan) atPlaces(baseDir string, words int, fn func(dir string, keyOf func(string) string)) {
	prev := s.at
	defer func() { s.at = prev }()
	s.at = ""
	fn(baseDir, func(t string) string { return t })
	if s.tr == nil {
		return
	}
	for _, d := range s.tr.judged() {
		if s.overBudget || !s.spend(psCostCommand+psCostWord*words) {
			return
		}
		before := s.lookups().Lookups()
		s.at = d
		fn(d, func(t string) string { return s.placedTarget(d, t) })
		// The lookups made in a further folder are this folder's work: charged here, and not again by chargeLookups.
		if n := s.lookups().Lookups() - before; n > 0 {
			s.memoCharged += n
			s.spend(psCostLookup * n)
		}
	}
}

// placedTarget is the action-key spelling of a destructive-fs target judged in folder dir: an absolute target, one
// behind a variable, and any target in the text's own folder as written; a relative target elsewhere as the path
// from the text's own folder to it, so an override for a delete in one folder never releases the same text in
// another.
func (s *scan) placedTarget(dir, target string) string {
	t := strings.TrimSpace(target)
	if t == "" || isAbsAnyOS(strings.ReplaceAll(homeRelative(t), `\`, "/")) || strings.ContainsAny(t, "$%") ||
		s.tr == nil || foldPath(dir) == foldPath(s.tr.start) {
		return target
	}
	full, ok := s.canon(dir).Folder(t)
	if !ok {
		return strings.TrimRight(dir, "/") + "/" + strings.ReplaceAll(t, `\`, "/")
	}
	if rel, err := filepath.Rel(filepath.FromSlash(s.tr.start), filepath.FromSlash(full)); err == nil {
		return filepath.ToSlash(rel)
	}
	return full
}
