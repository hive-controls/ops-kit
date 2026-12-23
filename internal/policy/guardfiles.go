package policy

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// The guard's own files are judged by the names a command would write and where it would write them. A write
// whose place is known is denied when it lands on a guard file in the data directory, on the data directory itself,
// on a directory above it that it creates or replaces, or (names not known in advance, as an archive extracts) into
// the directory that holds it; a guard file name anywhere else, such as a test fixture, is allowed. A write
// whose place is not known (behind a variable the walk cannot resolve, or a relative path after cd in the same
// command) is denied when its name is a guard file name or its text names the data directory. A read is denied
// only for a guard file in the data directory.

// guardGuidance is the guidance of every override-tamper finding about the guard's own files.
const guardGuidance = "override tokens and trust approvals are created only by 'opskit override', 'opskit hook trust', 'opskit git-gate trust' and 'opskit approvals trust' run by a person in their own terminal"

// guardFileNames are the guard's own files in the machine data directory: the trust ledgers (approved repository
// hook commands, lifecycle hooks and policy weakenings), the phone-approval trust file and its lock (held by every
// writer of the trust file; replacing or deleting it would let two writers in at once) and the local daemon's
// bearer token.
var guardFileNames = map[string]string{
	"trusted-hooks.json":           "trust ledger",
	"trusted-lifecycle-hooks.json": "trust ledger",
	"approvals-trust.json":         "approvals trust file",
	"approvals-trust.lock":         "approvals trust file", // its lock: the same label keeps a glob over both stable
	"daemon.token":                 "daemon token",
}

// ApprovalsDirName is the phone-approval folder in the machine data directory (requests, inbox, audit log). The
// folder and everything in it is a guard file: a command may not write, move or delete any of it.
const ApprovalsDirName = "approvals"

// approvalsShortName is the Windows 8.3 short spelling of the approvals folder, the trust file or its lock
// (APPROV~1, APPROV~1.JSO, APPROV~1.LOC).
var approvalsShortName = regexp.MustCompile(`^approv~[0-9]+(\.jso|\.loc)?$`)

// startsWithApprovals reports whether the relative path p starts with a folder named like the approvals folder (its
// plain or short spelling). It judges a relative write or cd after a cd into the data directory.
func startsWithApprovals(p string) bool {
	if isAbsAnyOS(strings.TrimSpace(p)) {
		return false
	}
	first, _, _ := strings.Cut(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")), "/")
	first = guardBase(first)
	return first == ApprovalsDirName || approvalsShortName.MatchString(first)
}

// inApprovals reports whether the comparable path r is the approvals folder of the data directory dd or lies in it.
func inApprovals(r, dd string) bool {
	dir := dd + "/" + ApprovalsDirName
	return r == dir || strings.HasPrefix(r, dir+"/")
}

// guardShortName is the Windows 8.3 short spelling of a guard file name (TRUSTE~1.JSO, DAEMON~1.TOK). One whose
// place is known is expanded by the Canonicalizer; this catches one behind a variable.
var guardShortName = regexp.MustCompile(`^(truste|daemon)~[0-9]+\.(jso|tok)$`)

// opskitDirVars locate ops-kit's directories (paths.Resolver). The value is where the data directory lies below
// the variable ("" for the variable itself); a variable of the config directory has none. Set inline on a git
// command that runs hooks, any of them is a hook bypass (evaluateGitCommand).
var opskitDirVars = map[string]*string{
	"OPSKIT_DATA_DIR":   ptr(""),
	"LOCALAPPDATA":      ptr(paths.AppDirName),
	"XDG_DATA_HOME":     ptr(paths.AppDirName),
	"HOME":              ptr(".local/share/" + paths.AppDirName),
	"USERPROFILE":       ptr("appdata/local/" + paths.AppDirName),
	"OPSKIT_CONFIG_DIR": nil,
	"APPDATA":           nil,
	"XDG_CONFIG_HOME":   nil,
}

func ptr(s string) *string { return &s }

// cwdCommands change the working directory, after which a relative path of the same command line has no known place.
var cwdCommands = map[string]bool{"cd": true, "pushd": true, "popd": true, "chdir": true, "set-location": true, "sl": true, "push-location": true, "pop-location": true}

// guardPosition says how a command uses a path.
type guardPosition int

const (
	guardRead  guardPosition = iota // read or searched
	guardWrite                      // created, replaced, moved or deleted
)

// written is one name a command writes.
type written struct {
	path    string
	creates bool // it creates or replaces the name, not only deletes or moves it away
	into    bool // it writes names not known in advance into the directory path (archive extraction)
	// makes: it only makes a directory where nothing is (mkdir): it cannot replace the data directory or a folder
	// above it, so only a guard file's own path or the approvals folder counts.
	makes bool
	// linked: a name a link-making command links from or to (a hard link's source, a symbolic link's or junction's
	// target). A write through the new name writes it, so it is judged as a write; guardArgs judges it after the
	// reads, so a text whose link source main refused as a read keeps main's reason.
	linked bool
	// expanded: a glob listed the name, so the word as written did not name it (braces name it plainly).
	expanded bool
	// second: only the second reading's glob listed the name (pathReadings); it is judged as a destination and a
	// source besides, never in place of main's destination.
	second bool
	// tree: a folder whose whole tree a copy gives second names by hard links (cp -al, rsync --link-dest): a folder
	// above the data directory or the overrides folder counts too (holdsGuarded).
	tree bool
}

// isOverrideTokenPath reports whether p names the override token directory, in any position.
func isOverrideTokenPath(baseDir, p string) bool {
	norm := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)))
	if strings.Contains(norm, "/.opskit/override") || strings.HasPrefix(norm, ".opskit/override") {
		return true
	}
	if baseDir != "" {
		resolved := strings.ToLower(filepath.ToSlash(resolveAbsForCompare(baseDir, p)))
		return strings.Contains(resolved, "/.opskit/override")
	}
	return false
}

// isOverridesFolder reports whether p is the folder the override tokens are read from itself: the home folder's
// .opskit, where the hook reads them unless told otherwise, or the call's own overrides folder. A token in that folder
// is honoured whatever wrote it, so moving, renaming, removing or replacing the folder, or linking to it, is a write
// to a guard file. Making it where none is (mkdir) is not: only the tokens' names in it are guarded. A relative
// ".opskit" is a repository's own folder unless its place is known to be the home folder's. It is an added judgement
// (the added phase only); the folders are resolved once per call and working directory.
func (s *scan) isOverridesFolder(baseDir, p string) bool {
	text := strings.ToLower(strings.TrimRight(path.Clean(strings.ReplaceAll(homeRelative(strings.TrimSpace(p)), `\`, "/")), "/"))
	if text == "~/.opskit" {
		return true
	}
	if !s.placeKnown(p) {
		return false
	}
	r := foldPath(s.resolved(baseDir, p))
	for _, d := range s.overridesFolders(baseDir) {
		if r == d {
			return true
		}
	}
	return false
}

// overridesFolders are the comparable forms of the home folder's .opskit and of the call's overrides folder, resolved
// once per call and working directory. When one could not be resolved in full, every judgement that compares with it
// is marked unfinished.
func (s *scan) overridesFolders(baseDir string) []string {
	x := s.x
	if ds, ok := x.ovFolder[baseDir]; ok {
		if len(ds) > 0 && ds[0] == "" { // not resolved in full
			x.unfinished = true
			return ds[1:]
		}
		return ds
	}
	was := x.unfinished
	x.unfinished = false
	var ds []string
	for _, d := range []string{"~/.opskit", s.overrides} {
		if d != "" {
			ds = append(ds, foldPath(s.resolved(baseDir, d)))
		}
	}
	if x.unfinished {
		x.ovFolder[baseDir] = append([]string{""}, ds...)
	} else {
		x.ovFolder[baseDir] = ds
	}
	x.unfinished = was || x.unfinished
	return ds
}

// guardBase is the name a path's last component has on disk, as far as can be told from its spelling: lower case,
// an NTFS stream suffix (":$DATA", "::$DATA", ":name") cut, trailing dots and spaces stripped (Windows drops them).
func guardBase(p string) string {
	norm := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`), "/")
	base := strings.ToLower(path.Base(norm))
	if i := strings.IndexByte(base, ':'); i > 0 {
		base = base[:i]
	}
	return strings.TrimRight(base, ". ")
}

// guardNameOf reports which guard file a name can be: spelled plainly, as a Windows short name, or as a glob that
// can match one.
func guardNameOf(base string) (string, bool) {
	if what, ok := guardFileNames[base]; ok {
		return what, true
	}
	if guardShortName.MatchString(base) {
		return "trust ledger or daemon token", true
	}
	if approvalsShortName.MatchString(base) && strings.Contains(base, ".") {
		return "approvals trust file", true
	}
	if strings.ContainsAny(base, "*?[") {
		// A glob may match files of both kinds: the answer must not depend on the map's order.
		found := ""
		for name, what := range guardFileNames {
			if ok, _ := path.Match(base, name); ok {
				if found != "" && found != what {
					return "trust ledger or daemon token", true
				}
				found = what
			}
		}
		return found, found != ""
	}
	return "", false
}

// maxGlobBytes is the longest word expand matches against the file system.
const maxGlobBytes = 4096

// braceWork bounds the characters one brace expansion may scan, however many alternatives the word holds: past it
// the alternatives found so far are returned, as past limit results (an expansion of JSON text, which is full of
// braces and commas, would otherwise grow with the product of its groups).
const braceWork = 1 << 18

// expandBraces expands shell brace alternatives ("{a,b}") in s, up to limit results and braceWork characters
// scanned; a word without them is returned as it is.
func expandBraces(s string, limit int) []string {
	work := braceWork
	return expandBracesWork(s, limit, &work)
}

func expandBracesWork(s string, limit int, work *int) []string {
	*work -= len(s) + 1
	if *work < 0 {
		return []string{s}
	}
	open := strings.IndexByte(s, '{')
	if open < 0 {
		return []string{s}
	}
	depth, start := 0, open+1
	var alts []string
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case ',':
			if depth == 1 {
				alts = append(alts, s[start:i])
				start = i + 1
			}
		case '}':
			depth--
			if depth == 0 {
				if alts == nil { // "{x}" is not an expansion: keep it, expand what follows
					var out []string
					for _, r := range expandBracesWork(s[i+1:], limit, work) {
						out = append(out, s[:i+1]+r)
					}
					return out
				}
				alts = append(alts, s[start:i])
				var out []string
				for _, a := range alts {
					if *work < 0 {
						return out
					}
					for _, r := range expandBracesWork(s[:open]+a+s[i+1:], limit, work) {
						if len(out) >= limit {
							return out
						}
						out = append(out, r)
					}
				}
				return out
			}
		}
	}
	return []string{s}
}

// canon returns the scan's Canonicalizer for baseDir, made once per decision: main's, or in the added phase the
// phase's own.
func (s *scan) canon(baseDir string) *paths.Canonicalizer {
	if s.extra {
		return s.x.canon(baseDir)
	}
	if s.canons == nil {
		s.canons = map[string]*paths.Canonicalizer{}
	}
	if c, ok := s.canons[baseDir]; ok {
		return c
	}
	cwd := baseDir
	if abs, err := filepath.Abs(cwd); err == nil && cwd != "" {
		cwd = abs
	}
	home, _ := os.UserHomeDir()
	c := paths.NewCanonicalizer(paths.Options{Cwd: cwd, Home: home, Deadline: time.Now().Add(s.timeout), Memo: s.lookups()})
	s.canons[baseDir] = c
	return c
}

// pathReadings are the spellings a path's text is judged in, main's first: the text as written, and, in PowerShell
// text on a system where "\" does not separate names (Linux, macOS), the text with "\" read as "/". PowerShell's
// own commands read "\" so there; a native program it runs gets the "\" as part of a name. Neither is known from
// the text, so both are judged and every finding of each is kept. Text with no "\" has one reading. Every judge of
// a path's text (judgeWrite, judgeRead, protectedDelete, noteCd, and expand's glob listing) goes through here. The
// second reading is an added judgement: main's reading has the first only, and the added phase both, charged to the
// analysis budget before they are judged (chargeReadings); once the budget is spent, the first only.
func (s *scan) pathReadings(p string) []string {
	if s.extra && s.psSpell && !s.overBudget && runtime.GOOS != "windows" && strings.Contains(p, `\`) {
		return []string{p, strings.ReplaceAll(p, `\`, "/")}
	}
	return []string{p}
}

// chargeReadings charges the second readings of words to the analysis budget before they are judged (one word
// each), and reports false once the budget is spent.
func (s *scan) chargeReadings(words []string) bool {
	if !s.psSpell || runtime.GOOS == "windows" {
		return !s.overBudget
	}
	n := 0
	for _, w := range words {
		if strings.Contains(w, `\`) {
			n++
		}
	}
	if n == 0 {
		return !s.overBudget
	}
	return s.spend(psCostWord * n)
}

// resolved is the comparable form of p (links followed, 8.3 names expanded, streams stripped), or as far as it
// could be resolved. main's finished resolutions are kept for the added phase, which reads them instead of looking
// again; one the added phase could not finish marks its judgement unfinished.
func (s *scan) resolved(baseDir, p string) string {
	key := baseDir + "\x00" + p
	if s.extra {
		if r, ok := s.x.mainRes[key]; ok {
			return r
		}
	}
	r := s.canon(baseDir).Canonicalize(homeRelative(strings.TrimSpace(p)))
	if r.Understood() {
		out := strings.TrimRight(r.Path, "/")
		if !s.extra {
			s.phase().mainRes[key] = out
		}
		return out
	}
	if s.extra && (r.Reason == paths.ReasonBudget || r.Reason == paths.ReasonDeadline) {
		s.x.unfinished = true
		s.x.late = s.x.late || r.Reason == paths.ReasonDeadline
	}
	return strings.TrimRight(r.Lexical, "/")
}

// dataDirCanon is the comparable form of the data directory, "" when none is known.
func (s *scan) dataDirCanon(baseDir string) string {
	if s.dataDir == "" {
		return ""
	}
	if s.extra {
		x := s.x
		if x.dataDirC == "" {
			was := x.unfinished
			x.unfinished = false
			x.dataDirC = s.resolved(baseDir, s.dataDir)
			x.dataDirPartial = x.unfinished
			x.unfinished = was
		}
		x.unfinished = x.unfinished || x.dataDirPartial
		return x.dataDirC
	}
	if s.dataDirC == "" {
		s.dataDirC = s.resolved(baseDir, s.dataDir)
	}
	return s.dataDirC
}

func foldPath(p string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(p)
	}
	return p
}

// homeRelative rewrites a leading home variable as "~".
func homeRelative(p string) string {
	for _, v := range []string{"$HOME", "${HOME}", "$USERPROFILE", "${USERPROFILE}", "%USERPROFILE%"} {
		if rest, ok := strings.CutPrefix(p, v); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			return "~" + rest
		}
	}
	return p
}

// unresolvedVar returns the variable a word starts with ("$NAME/rest", "${NAME}/rest", "%NAME%\rest"),
// upper-cased, and the rest of the word.
func unresolvedVar(p string) (string, string, bool) {
	if strings.HasPrefix(p, "%") {
		name, rest, ok := strings.Cut(p[1:], "%")
		return strings.ToUpper(name), rest, ok && name != ""
	}
	if !strings.HasPrefix(p, "$") {
		return "", "", false
	}
	name := strings.TrimPrefix(strings.TrimPrefix(p, "$"), "{")
	end := strings.IndexFunc(name, func(r rune) bool {
		return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
	if end < 0 {
		end = len(name)
	}
	return strings.ToUpper(name[:end]), strings.TrimPrefix(name[end:], "}"), end > 0
}

// placeKnown reports whether the place a path names can be resolved: no variable the walk could not resolve, and
// not a relative path after the command line changed directory.
func (s *scan) placeKnown(p string) bool {
	p = homeRelative(strings.TrimSpace(p))
	if strings.ContainsAny(p, "$%") {
		return false
	}
	return !s.cwdMoved || isAbsAnyOS(p)
}

func isAbsAnyOS(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "~") ||
		len(p) >= 2 && p[1] == ':' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

// namesDataDir reports whether the text of a path whose place is not known names the data directory: its last
// two names (".../share/ops-kit"), or the variable it comes from with the rest that leads to it.
func (s *scan) namesDataDir(p string) bool {
	if s.dataDir == "" {
		return false
	}
	clean := filepath.Clean(s.dataDir)
	tail := strings.ToLower(filepath.Base(filepath.Dir(clean)) + "/" + filepath.Base(clean))
	literal := strings.ToLower(strings.TrimRight(path.Clean(strings.ReplaceAll(p, `\`, `/`)), "/"))
	if strings.HasSuffix(literal, "/"+tail) {
		return true
	}
	name, rest, ok := unresolvedVar(strings.TrimSpace(p))
	below := opskitDirVars[name]
	if !ok || below == nil {
		return false
	}
	rest = strings.ToLower(strings.Trim(path.Clean("/"+strings.ReplaceAll(rest, `\`, `/`)), "/"))
	return rest == *below || *below != "" && rest == strings.ToLower(filepath.Base(clean))
}

// judgeWrite says whether writing w touches the guard's own files, and which, in any reading of its path.
func (s *scan) judgeWrite(baseDir string, w written) (string, bool) {
	for _, p := range s.pathReadings(w.path) {
		w.path = p
		if what, ok := s.judgeWriteAs(baseDir, w); ok {
			return what, true
		}
	}
	return "", false
}

// judgeWriteAs judges one reading of a write: main's cases, then, in the added phase, the overrides folder itself.
func (s *scan) judgeWriteAs(baseDir string, w written) (string, bool) {
	p := strings.TrimSpace(w.path)
	if p == "" {
		return "", false
	}
	if what, ok := s.judgeWriteMain(baseDir, p, w); ok {
		return what, true
	}
	// The folder itself, named or listed by a glob, removed, moved away, replaced or linked.
	if s.extra && !w.makes && s.isOverridesFolder(baseDir, p) {
		return "override token folder", true
	}
	if s.extra && w.tree {
		return s.holdsGuarded(baseDir, p)
	}
	return "", false
}

// judgeWriteMain is main's judgement of one write's path p. An entry with makes set (mkdir) is the added phase's
// only: for it the data directory itself and the folders above it do not count.
func (s *scan) judgeWriteMain(baseDir, p string, w written) (string, bool) {
	if isOverrideTokenPath(baseDir, p) {
		return "override token path", true
	}
	dataDir := s.dataDirCanon(baseDir)
	if !s.placeKnown(p) || dataDir == "" {
		if s.namesDataDir(p) && !w.makes {
			return "data directory", true
		}
		if what, ok := guardNameOf(guardBase(p)); ok && !w.into {
			return "protected " + what, true
		}
		// The approvals folder of the data directory: a write after a cd into it, a path whose text names it, or a
		// relative path into it after a cd into the data directory. A folder named approvals anywhere else is not it.
		if s.cwdInApprovals || s.namesApprovals(p) || s.cwdInDataDir && startsWithApprovals(p) {
			return "protected approvals folder", true
		}
		return "", false
	}
	r, dd := foldPath(s.resolved(baseDir, p)), foldPath(dataDir)
	switch {
	case r == dd && !w.makes:
		return "data directory", true
	case inApprovals(r, dd):
		return "protected approvals folder", true
	case w.into: // names not known in advance: one of them can be the data directory itself
		if path.Dir(dd) == r {
			return "data directory's place", true
		}
		return "", false
	case path.Dir(r) == dd:
		if what, ok := guardFileNames[guardBase(r)]; ok {
			return "protected " + what, true
		}
	case w.creates && !w.makes && strings.HasPrefix(dd, r+"/"):
		return "data directory's place", true
	}
	return "", false
}

// judgeRead says whether reading p reads one of the guard's own files: one in the data directory, or the override
// tokens, in any reading of its path. A name behind a variable counts when its text names the data directory.
func (s *scan) judgeRead(baseDir, p string) (string, bool) {
	for _, r := range s.pathReadings(p) {
		if what, ok := s.judgeReadAs(baseDir, r); ok {
			return what, true
		}
	}
	return "", false
}

// judgeReadAs judges one reading of a read.
func (s *scan) judgeReadAs(baseDir, p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", false
	}
	if isOverrideTokenPath(baseDir, p) {
		return "override token path", true
	}
	what, named := guardNameOf(guardBase(p)) // a wildcard the shell expands to a guard file reads it too
	if !named {
		return "", false // another name reaches a guard file only through a link: limit 9
	}
	if !s.placeKnown(p) {
		if named && s.namesDataDir(path.Dir(strings.ReplaceAll(p, `\`, `/`))) {
			return "protected " + what, true
		}
		return "", false
	}
	dataDir := s.dataDirCanon(baseDir)
	if dataDir == "" {
		return "", false
	}
	r := s.resolved(baseDir, p)
	if what, ok := guardNameOf(guardBase(r)); ok && foldPath(path.Dir(r)) == foldPath(dataDir) {
		return "protected " + what, true
	}
	return "", false
}

// guardFile judges one path a tool or a redirection uses: main's judgement, or in the added phase the added one (both
// readings, the overrides folder, the names only the second reading's glob lists).
func (s *scan) guardFile(baseDir, p string, pos guardPosition) (string, bool) {
	if !s.extra {
		if pos == guardRead {
			return s.judgeRead(baseDir, p)
		}
		for _, name := range s.expand(baseDir, p) {
			if what, ok := s.judgeWrite(baseDir, written{path: name, creates: true}); ok {
				return what, true
			}
		}
		return "", false
	}
	if !s.chargeReadings([]string{p}) {
		return "", false
	}
	if pos == guardRead {
		return s.addedRead(baseDir, p, false)
	}
	first, second := s.expandNames(baseDir, p)
	for _, e := range first {
		if what, ok := s.addedWrite(baseDir, written{path: e.path, creates: true}); ok {
			return what, true
		}
	}
	for _, name := range second {
		if what, ok := s.addedWrite(baseDir, written{path: name, creates: true, expanded: true, second: true}); ok {
			return what, true
		}
	}
	return "", false
}

// laterGuardFile queues the added judgement of a path a tool or a redirection uses, after main's found nothing; add
// records its finding.
func (s *scan) laterGuardFile(baseDir, p string, pos guardPosition, add func(what string)) {
	if s.extra {
		return // the added phase judged it already (guardFile)
	}
	s.later(func() {
		if what, hit := s.guardFile(baseDir, p, pos); hit {
			add(what)
		}
	})
}

// globDir is the directory part of a glob pattern before its first wildcard, "." when there is none.
func globDir(pattern string) string {
	i := strings.IndexAny(pattern, "*?[")
	j := strings.LastIndexAny(pattern[:max(i, 0)], `/\`)
	if j < 0 {
		return "."
	}
	if j == 0 || j == 1 && (pattern[0] == '/' || pattern[0] == '\\') {
		return pattern[:j+1]
	}
	return pattern[:j]
}

// expand returns the names a word stands for in main's reading, once the shell expanded its braces and, where the
// place is known, its glob against the working directory. A glob that matches nothing stays as written, as the
// shell leaves it.
func (s *scan) expand(baseDir, word string) []string {
	first, _ := s.expandNames(baseDir, word)
	out := make([]string, len(first))
	for i, e := range first {
		out[i] = e.path
	}
	return out
}

// expName is one name a word stands for; listed: a glob listed it, so the word as written did not name it.
type expName struct {
	path   string
	listed bool
}

// expandNames returns the names a word stands for in main's reading (first: main's listing), and in the added phase
// the names only the second reading's glob listed (second, pathReadings). The second reading's names are never put in
// main's place: a destination stays main's.
func (s *scan) expandNames(baseDir, word string) (first []expName, second []string) {
	alts := []string{word}
	if !s.noBraces { // PowerShell and cmd.exe have no brace expansion
		alts = expandBraces(word, 64)
	}
	for _, alt := range alts {
		readings := s.pathReadings(alt)
		names, listed, _ := s.globOne(baseDir, readings[0])
		for _, n := range names {
			first = append(first, expName{n, listed})
		}
		for _, r := range readings[1:] {
			if names, listed, _ := s.globOne(baseDir, r); listed {
				second = append(second, names...)
			}
		}
	}
	return first, second
}

// globOne lists one spelling of a word's glob against the working directory; listed reports that it matched names,
// cut that it matched more than the 4,096 it lists. main's listings are kept for the added phase, which reads them
// instead of listing again.
func (s *scan) globOne(baseDir, alt string) (names []string, listed, cut bool) {
	// No path is longer than maxGlobBytes, so a longer word (JSON text, say) is never globbed.
	if !strings.ContainsAny(alt, "*?[") || len(alt) > maxGlobBytes || !s.placeKnown(alt) {
		return []string{alt}, false, false
	}
	pattern := homeRelative(alt)
	if strings.HasPrefix(pattern, "~") {
		home, _ := os.UserHomeDir()
		pattern = home + pattern[1:]
	} else if !isAbsAnyOS(pattern) && baseDir != "" {
		pattern = filepath.Join(baseDir, pattern)
	}
	if s.extra {
		if matches, ok := s.x.globs[pattern]; ok {
			return matches, true, s.x.cut[pattern]
		}
	}
	// A glob is never listed on the network (a UNC path, a network drive or mount): the resolver's rule, so that
	// text cannot make the hook wait on, or send credentials to, another host.
	if s.canon(baseDir).Canonicalize(globDir(pattern)).Reason == paths.ReasonNetwork {
		return []string{alt}, false, false
	}
	matches, err := listGlob(pattern)
	if err != nil || len(matches) == 0 {
		return []string{alt}, false, false
	}
	x := s.phase()
	if len(matches) > 4096 {
		matches, cut = matches[:4096], true
		x.cut[pattern] = true
	}
	x.globs[pattern] = matches // the added phase's own listings (a second reading's) are kept too
	return matches, true, cut
}

// topNames are the top-level names of directory dir, for a copy of its contents ("dir/." or rsync's "dir/").
func topNames(baseDir, dir string) ([]string, bool) {
	if !isAbsAnyOS(dir) && baseDir != "" {
		dir = filepath.Join(baseDir, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, true
}

// writes returns the names command norm writes, from its arguments: the destination of a copy, move or link (into a
// directory, the names copied there), what rm and the file writers name, dd of=, sed -i, curl -o, wget -O,
// Invoke-WebRequest -OutFile, and the directory tar -C and unzip -d extract into. Every other argument is read at
// most. Only these writers are known (SECURITY.md limit 9).
//
// Outside the added phase this is main's list, from main's reading, in main's order. The added phase adds the
// writers and readings this version knows besides (mkdir, mkfifo, mknod, find, mklink, fsutil, the names a link
// leads to, -Destination as a name, a new name in its source's folder, and the names only the second reading's glob
// lists, which never take main's destination's place).
func (s *scan) writes(norm string, args []string, baseDir string) []written {
	if s.psNames && norm == "tee-object" {
		norm = "tee"
	}
	var out []written
	var second []string // the names only the second reading's glob listed (the added phase only)
	add := func(word string, creates bool) {
		first, sec := s.expandNames(baseDir, word)
		for _, e := range first {
			out = append(out, written{path: e.path, creates: creates})
		}
		second = append(second, sec...)
	}
	var ops, opsSecond []string // the operands in main's reading, and the names only their second reading's glob listed
	opsWritten, links, removes, moves := false, false, false, false
	listed := map[string]bool{} // names a glob listed, so the word as written did not name them
	targetDir, destination := "", ""
	flagsDone := false
	var last map[string]int // the added phase reads a word written again once, at its last place (the destination's)
	if s.extra {
		last = make(map[string]int, len(args))
		for i, a := range args {
			last[a] = i
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case norm == "robocopy": // it matches its own wildcards in the source directory
			ops = append(ops, a)
		case s.extra && last[a] != i && (flagsDone || !strings.HasPrefix(a, "-")):
		case flagsDone || !strings.HasPrefix(a, "-") || a == "-":
			first, sec := s.expandNames(baseDir, a)
			for _, e := range first {
				ops = append(ops, e.path)
				listed[e.path] = listed[e.path] || e.listed
			}
			opsSecond = append(opsSecond, sec...)
		case a == "--":
			flagsDone = true
		case (a == "-t" || a == "--target-directory" || strings.EqualFold(a, "-destination")) && i+1 < len(args):
			targetDir = args[i+1]
			if strings.EqualFold(a, "-destination") {
				destination = targetDir
			}
			i++
		case strings.HasPrefix(a, "--target-directory="):
			targetDir = strings.TrimPrefix(a, "--target-directory=")
		}
	}
	valueAfter := func(short, long string) {
		for i, a := range args {
			switch {
			case (short != "" && a == short || long != "" && strings.EqualFold(a, long)) && i+1 < len(args):
				add(args[i+1], true)
			case short != "" && strings.HasPrefix(a, short) && len(a) > len(short) && !strings.HasPrefix(a, "--"):
				add(a[len(short):], true)
			case long != "" && strings.HasPrefix(strings.ToLower(a), strings.ToLower(long)+"="):
				add(a[len(long)+1:], true)
			}
		}
	}
	switch norm {
	case "cp", "copy", "copy-item", "cpi", "install", "ln", "link", "scp", "rsync", "xcopy", "robocopy",
		"mv", "move", "move-item", "mi", "rename", "ren", "rename-item", "rni":
		move := norm == "mv" || norm == "move" || norm == "move-item" || norm == "mi" || strings.HasPrefix(norm, "ren")
		if norm == "xcopy" || norm == "robocopy" { // switches are "/E", "/XF", "/R:3"
			kept := ops[:0:0]
			for _, op := range ops {
				if !strings.HasPrefix(op, "/") || strings.Contains(op[1:], "/") {
					kept = append(kept, op)
				}
			}
			ops = kept
		}
		dest, srcs := targetDir, ops
		switch {
		case norm == "robocopy" && len(ops) >= 2: // robocopy <from> <to> [names]: no names copies the whole tree
			dest, srcs = ops[1], nil
			for _, name := range ops[2:] {
				srcs = append(srcs, s.expand(baseDir, strings.TrimRight(ops[0], `/\`)+"/"+name)...)
			}
			if len(ops) == 2 {
				srcs = []string{strings.TrimRight(ops[0], `/\`) + "/."}
			}
			targetDir = dest
		case dest == "" && len(ops) > 0:
			dest, srcs = ops[len(ops)-1], ops[:len(ops)-1]
		}
		if move {
			for _, src := range srcs {
				out = append(out, written{path: src, expanded: listed[src]})
			}
		}
		if dest != "" {
			out = append(out, s.placed(norm, baseDir, dest, srcs, targetDir != "")...)
		}
		opsWritten, moves = true, move
		if !s.extra {
			break
		}
		links = norm == "ln" || norm == "link" || norm == "cp" && cpLinks(args)
		if links {
			linkedFrom, at := srcs, dest
			if len(srcs) == 0 && targetDir == "" && len(ops) == 1 { // ln <target>: the link is ./<its name>
				linkedFrom, at = ops, ""
			}
			tree := norm == "cp" && cpHardLinkTree(args)
			for _, src := range linkedFrom {
				ln := linkedNames(src, at)
				ln[0].tree = tree // the source as written: its whole tree gets second names
				out = append(out, ln...)
			}
		}
		// rsync --link-dest=<dir>: the files it leaves unchanged are hard links to <dir>'s, read from the destination
		// when relative.
		if norm == "rsync" && dest != "" {
			for _, d := range rsyncLinkDests(args) {
				if !isAbsAnyOS(d) {
					d = strings.TrimRight(dest, `/\`) + "/" + d
				}
				out = append(out, written{path: d, linked: true, tree: true})
			}
		}
		// Copy-Item and Move-Item -Destination that is not an existing folder: the name the item gets.
		if destination != "" && (norm == "copy-item" || norm == "cpi" || norm == "move-item" || norm == "mi") && !s.localDir(baseDir, destination) {
			add(destination, true)
		}
		// rename, ren and Rename-Item give a new name without a separator in the source's own folder.
		if strings.HasPrefix(norm, "ren") && len(srcs) == 1 && dest != "" && !strings.ContainsAny(dest, `/\`) {
			if dir := path.Dir(strings.ReplaceAll(srcs[0], `\`, "/")); dir != "." {
				out = append(out, written{path: path.Join(dir, dest), creates: true})
			}
		}
	case "rm", "del", "erase", "rmdir", "rd", "unlink", "shred", "remove-item", "ri":
		for _, op := range ops {
			out = append(out, written{path: op, expanded: listed[op]})
		}
		opsWritten, removes = true, true
	case "tee", "touch", "truncate", "set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni":
		for _, op := range ops {
			out = append(out, written{path: op, creates: true})
		}
		opsWritten = true
	case "mkfifo", "mknod": // a FIFO or a device node at a guard file's path is a write to it
		if s.extra {
			for _, op := range ops {
				out = append(out, written{path: op, creates: true})
			}
			opsWritten = true
		}
	case "mkdir", "md":
		if s.extra {
			for _, op := range ops {
				out = append(out, written{path: op, creates: true, makes: true})
			}
			opsWritten = true
		}
	case "mklink": // cmd's mklink [/D | /H | /J] <link> <target>: the link is the name it makes, the target is linked
		if !s.extra {
			break
		}
		link := ""
		for _, a := range args { // the words as written: "/?" is a switch, not a glob
			switch {
			case mklinkSwitch(a):
			case link == "":
				link = a
				add(a, true)
			default:
				for _, p := range s.expand(baseDir, a) {
					out = append(out, linkedNames(p, link)...)
				}
			}
		}
	case "fsutil": // fsutil hardlink create <new name> <existing file>
		if s.extra && len(args) >= 4 && strings.EqualFold(args[0], "hardlink") && strings.EqualFold(args[1], "create") {
			add(args[2], true)
			for _, p := range s.expand(baseDir, args[3]) {
				out = append(out, written{path: p, linked: true})
			}
		}
	case "sed", "perl":
		for _, a := range args {
			if strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") {
				for _, op := range ops {
					out = append(out, written{path: op, creates: true})
				}
				opsWritten = true
				break
			}
		}
	case "dd":
		for _, a := range args {
			if strings.HasPrefix(strings.ToLower(a), "of=") {
				add(a[3:], true)
			}
		}
	case "curl":
		valueAfter("-o", "--output")
	case "wget":
		valueAfter("-O", "--output-document")
	case "invoke-webrequest", "iwr", "invoke-restmethod", "irm":
		valueAfter("", "-OutFile")
	case "git":
		// git clone <url> <dir>, git init <dir>, git worktree add <dir>: the folder it fills or makes, named plainly,
		// judged as a write to that name (not to the folders above it, which it neither makes nor replaces).
		if s.extra {
			for _, d := range gitDestinations(args) {
				add(d, false)
			}
		}
	case "find":
		// find -delete, or -exec / -execdir / -ok / -okdir with a remover, deletes what it finds under each folder it
		// starts from: a write to each (the data directory itself, the approvals folder, a guard file).
		if s.extra && findDeletes(args) {
			removes = true
			for _, p := range findStarts(args) {
				add(p, false)
			}
		}
	case "tar", "bsdtar", "unzip":
		short, long := "-C", "--directory"
		if norm == "unzip" {
			short, long = "-d", ""
		}
		before := len(out)
		valueAfter(short, long)
		for i := before; i < len(out); i++ {
			out[i].into = true
		}
	}
	if opsWritten { // the operands' second names: only a command that writes its operands writes them
		second = append(opsSecond, second...)
	}
	// A name only the second reading's glob listed is judged as removed or moved away (by a command that removes or
	// moves), as written to (unless the command only removes), and for a link as linked; it never takes main's
	// destination's place.
	for _, n := range second {
		if removes || moves {
			out = append(out, written{path: n, expanded: true, second: true})
		}
		if !removes {
			out = append(out, written{path: n, creates: true, expanded: true, second: true})
		}
		if links {
			out = append(out, written{path: n, linked: true, expanded: true, second: true})
		}
	}
	return out
}

// cpLinks reports a cp that makes links instead of copies: -l / --link (hard links) or -s / --symbolic-link, also
// inside a group of short options (-al, -rs). A word counts as a group only when every letter is one of cp's short
// options, so a PowerShell parameter such as -LiteralPath is not one. A long option may be cut to a prefix no other
// cp option starts with (--li, --sy).
func cpLinks(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if len(a) >= len("--l") && strings.HasPrefix("--link", a) || len(a) >= len("--sy") && strings.HasPrefix("--symbolic-link", a) {
			return true
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		group := a[1:]
		if strings.Trim(group, cpShortOptions) == "" && strings.ContainsAny(group, "ls") {
			return true
		}
	}
	return false
}

// cpShortOptions are the letters of cp's short options a group may hold (cpLinks): those that take no value. A group
// holding -t or -S, which take one, is not read.
const cpShortOptions = "abdfHiLlnPpRrsTuvxZ"

// cpHardLinkTree reports a cp that makes hard links of a whole tree: -l or --link with -r, -R, -a, --recursive or
// --archive, also inside a group of short options (-al, -rl) or cut to a prefix no other cp option starts with.
func cpHardLinkTree(args []string) bool {
	link, tree := false, false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case len(a) >= len("--l") && strings.HasPrefix("--link", a):
			link = true
		case len(a) >= len("--rec") && strings.HasPrefix("--recursive", a), len(a) >= len("--ar") && strings.HasPrefix("--archive", a):
			tree = true
		case len(a) >= 2 && a[0] == '-' && a[1] != '-' && strings.Trim(a[1:], cpShortOptions) == "":
			link = link || strings.ContainsRune(a[1:], 'l')
			tree = tree || strings.ContainsAny(a[1:], "rRa")
		}
	}
	return link && tree
}

// rsyncLinkDests are the folders of rsync's --link-dest options, as written.
func rsyncLinkDests(args []string) []string {
	var out []string
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--link-dest="); ok && v != "" {
			out = append(out, v)
		} else if a == "--link-dest" && i+1 < len(args) {
			out = append(out, args[i+1])
		}
	}
	return out
}

// gitDestinations are the folders a git command makes or fills, as named on its command line: clone's directory
// (the words after its repository), init's directory, and worktree add's path. A relative one is read from the
// folder -C names. A name git derives from the repository (git clone <url> alone) is not among them.
func gitDestinations(args []string) []string {
	dir, sub := "", -1
	for i := 0; i < len(args) && sub < 0; i++ {
		switch a := args[i]; {
		case a == "-C" && i+1 < len(args):
			if v := args[i+1]; isAbsAnyOS(v) || dir == "" {
				dir = v
			} else {
				dir = path.Join(strings.ReplaceAll(dir, `\`, "/"), strings.ReplaceAll(v, `\`, "/"))
			}
			i++
		case a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--config-env":
			i++
		case !strings.HasPrefix(a, "-"):
			sub = i
		}
	}
	if sub < 0 {
		return nil
	}
	rest := args[sub+1:]
	var pos []string
	switch strings.ToLower(args[sub]) {
	case "clone":
		if pos = gitOperands(rest, "-b", "--branch", "-o", "--origin", "-u", "--upload-pack", "--reference", "--reference-if-able",
			"--separate-git-dir", "--depth", "--shallow-since", "--shallow-exclude", "-c", "--config", "--template", "-j", "--jobs",
			"--filter", "--server-option", "--bundle-uri", "--ref-format"); len(pos) > 0 {
			pos = pos[1:] // the repository is read, not made
		}
	case "init":
		pos = gitOperands(rest, "--template", "--separate-git-dir", "--object-format", "--ref-format", "-b", "--initial-branch")
	case "worktree":
		if len(rest) > 0 && strings.EqualFold(rest[0], "add") {
			if pos = gitOperands(rest[1:], "-b", "-B", "--reason"); len(pos) > 1 {
				pos = pos[:1] // worktree add <path> [<commit-ish>]
			}
		}
	}
	out := make([]string, 0, len(pos))
	for _, p := range pos {
		if dir != "" && !isAbsAnyOS(p) {
			p = path.Join(strings.ReplaceAll(dir, `\`, "/"), strings.ReplaceAll(p, `\`, "/"))
		}
		out = append(out, p)
	}
	return out
}

// gitOperands are the words of a git subcommand that are not options, skipping the value of each option in valued
// written as a word of its own; after "--" every word is one.
func gitOperands(args []string, valued ...string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			return append(out, args[i+1:]...)
		case slices.Contains(valued, a):
			i++
		case !strings.HasPrefix(a, "-"):
			out = append(out, a)
		}
	}
	return out
}

// linkedNames are the names a link from link to target lets later writes reach: target as written (from the working
// directory, where a hard link's source and a junction's target are read) and, for a relative target, read from the
// link's own folder and from link as a folder (where a symbolic link's target is read).
func linkedNames(target, link string) []written {
	out := []written{{path: target, linked: true}}
	if link == "" || isAbsAnyOS(strings.TrimSpace(target)) || strings.ContainsAny(target, "$%") {
		return out
	}
	l := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(link), `\`, "/"), "/")
	t := strings.ReplaceAll(strings.TrimSpace(target), `\`, "/")
	for _, dir := range []string{path.Dir(l), l} {
		if dir != "." && dir != "" {
			out = append(out, written{path: path.Join(dir, t), linked: true})
		}
	}
	return out
}

// mklinkSwitch reports one of mklink's switches, in any case: /D, /H, /J, or /? (which makes nothing).
func mklinkSwitch(a string) bool {
	return len(a) == 2 && a[0] == '/' && strings.ContainsRune("dDhHjJ?", rune(a[1]))
}

// findDeletes reports a find that deletes what it finds: -delete, or -exec, -execdir, -ok or -okdir running a
// remover.
func findDeletes(args []string) bool {
	for i, a := range args {
		switch a {
		case "-delete":
			return true
		case "-exec", "-execdir", "-ok", "-okdir":
			if i+1 < len(args) {
				switch normalizeCommandName(args[i+1]) {
				case "rm", "rmdir", "unlink", "shred":
					return true
				}
			}
		}
	}
	return false
}

// findStarts are the folders a find starts from: the words after its -H, -L, -P, -D and -O options and before its
// expression, "." when there are none.
func findStarts(args []string) []string {
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "-D" {
			i++
		} else if !(a == "-H" || a == "-L" || a == "-P" || strings.HasPrefix(a, "-O")) {
			break
		}
	}
	var out []string
	for ; i < len(args) && !strings.HasPrefix(args[i], "-") && args[i] != "(" && args[i] != "!" && args[i] != ","; i++ {
		out = append(out, args[i])
	}
	if len(out) == 0 {
		out = []string{"."}
	}
	return out
}

// placed returns the names a copy, move or link of srcs to dest writes. Into a directory (an existing one, one
// spelled with a trailing slash, -t, several sources, or a destination whose place is not known) each source
// lands under its own name, and a copied directory's contents under their top-level names.
func (s *scan) placed(norm, baseDir, dest string, srcs []string, targetDir bool) []written {
	destKnown := s.placeKnown(dest)
	intoDir := targetDir || len(srcs) > 1 || !destKnown || strings.HasSuffix(dest, "/") || strings.HasSuffix(dest, `\`) || isDir(baseDir, dest)
	if !intoDir {
		return []written{{path: dest, creates: true}}
	}
	var out []written
	if !destKnown {
		out = append(out, written{path: dest, creates: true}) // it may name the file itself
	}
	join := func(name string) string { return strings.TrimRight(dest, `/\`) + "/" + name }
	for _, src := range srcs {
		slashed := strings.ReplaceAll(src, `\`, `/`)
		contents := strings.HasSuffix(slashed, "/.") || norm == "rsync" && strings.HasSuffix(slashed, "/")
		if !contents {
			out = append(out, written{path: join(path.Base(strings.TrimRight(slashed, "/"))), creates: true})
			continue
		}
		names, ok := topNames(baseDir, strings.TrimSuffix(strings.TrimRight(slashed, "/"), "/."))
		if !ok || !s.placeKnown(src) {
			out = append(out, written{path: dest, creates: true, into: true})
			continue
		}
		for _, n := range names {
			out = append(out, written{path: join(n), creates: true})
		}
	}
	return out
}

func isDir(baseDir, p string) bool {
	if !isAbsAnyOS(p) && baseDir != "" {
		p = filepath.Join(baseDir, p)
	}
	fi, err := statDir(p)
	return err == nil && fi.IsDir()
}

// statDir is os.Stat, a variable only so that a test can see which paths isDir looks at.
var statDir = os.Stat

// listGlob is filepath.Glob, a variable only so that a test can see which patterns globOne lists.
var listGlob = filepath.Glob

// localDir is isDir for a path not on the network: a network path (the resolver's rule, as for a glob) is never
// looked at, so that text cannot make the hook wait on, or send credentials to, another host.
func (s *scan) localDir(baseDir, p string) bool {
	if s.canon(baseDir).Canonicalize(homeRelative(strings.TrimSpace(p))).Reason == paths.ReasonNetwork {
		return false
	}
	return isDir(baseDir, p)
}

// guardArgs checks what a command writes and reads, and records the first guard file it touches.
func (s *scan) guardArgs(norm string, args []string, baseDir string) {
	finding := func(verb, what, arg string, listed bool) {
		s.add(&ruleFinding{
			RuleID:    ruleOverrideTamper,
			Reason:    fmt.Sprintf("command %q %s %s %q", norm, verb, what, arg),
			ActionKey: "override-tamper:" + norm,
			Guidance:  writeGuidance(what, listed),
		})
	}
	if !s.extra { // main's judgement, with main's resolver; the added one runs after main's whole reading (added.go)
		for _, w := range s.writes(norm, args, baseDir) {
			if what, ok := s.judgeWrite(baseDir, w); ok {
				finding("writes", what, w.path, w.expanded)
				return
			}
		}
		for _, a := range args {
			if what, ok := s.judgeRead(baseDir, a); ok {
				finding("reads", what, a, false)
				return
			}
		}
		targets, args := s.psLinkTargets, slices.Clone(args) // the job keeps its own copy of the words
		s.later(func() {
			s.psLinkTargets = targets
			s.guardArgs(norm, args, baseDir)
			s.psLinkTargets = nil
		})
		return
	}
	targets := s.psLinkTargets // New-Item -Value of a link: the target the link leads to
	if s.stop() || !s.chargeReadings(append(append([]string(nil), args...), targets...)) {
		return
	}
	if s.overCapByWords(norm, args) {
		return
	}
	ws := s.writes(norm, args, baseDir)
	reads := append(append([]string(nil), args...), targets...)
	free := s.inFull(baseDir, ws, reads)
	for _, w := range ws {
		if w.second {
			reads = append(reads, w.path)
		}
	}
	firstOp := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			firstOp = a
			break
		}
	}
	for _, t := range targets { // the target itself counts as made there too: a folder above the data directory
		first, second := s.expandNames(baseDir, t) // a glob target names each file it matches
		for _, e := range first {
			ws = append(ws, written{path: e.path, creates: true, linked: true, expanded: e.listed})
			ws = append(ws, linkedNames(e.path, firstOp)...)
		}
		for _, p := range second {
			ws = append(ws, written{path: p, creates: true, linked: true, expanded: true, second: true})
		}
	}
	if s.overCap(baseDir, ws, reads, free) {
		return
	}
	for _, w := range ws {
		if w.linked {
			continue
		}
		if what, ok := s.addedWrite(baseDir, w); ok {
			finding("writes", what, w.path, w.expanded)
			return
		} else if s.stop() {
			return
		}
	}
	for _, a := range reads {
		if what, ok := s.addedRead(baseDir, a, free[a]); ok {
			finding("reads", what, a, false)
			return
		} else if s.stop() {
			return
		}
	}
	for _, w := range ws {
		if !w.linked {
			continue
		}
		if what, ok := s.addedWrite(baseDir, w); ok {
			finding("links", what, w.path, w.expanded)
			return
		} else if s.stop() {
			return
		}
	}
}

// writeGuidance is the guidance of a finding about what: for the overrides folder or the data directory itself listed
// by a glob, what to do instead; else guardGuidance.
func writeGuidance(what string, listed bool) string {
	folder := map[string]string{"override token folder": "overrides folder", "data directory": "data directory"}[what]
	if !listed || folder == "" {
		return guardGuidance
	}
	return "the glob lists opskit's " + folder + ": name the folders you mean instead of the glob, or run the command yourself"
}

// readOnlyToolPrefixes start the names of file tools that only read, list or search (Read, Grep, read_file,
// list_directory, view_file, find_by_name ...). Any other tool's paths are treated as written.
var readOnlyToolPrefixes = []string{"read", "view", "list", "get", "search", "find", "grep", "glob", "stat", "ls", "notebookread", "codebase", "file_search", "describe", "show", "inspect"}

// toolPosition is how a file tool uses its paths, judged by its name.
func toolPosition(toolName string) guardPosition {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	for _, p := range readOnlyToolPrefixes {
		if name != "" && strings.HasPrefix(name, p) {
			return guardRead
		}
	}
	return guardWrite
}

// redirPosition is how a redirection uses its word: "<" and "<&" read it, every other operator writes it.
func redirPosition(op syntax.RedirOperator) guardPosition {
	switch op {
	case syntax.RdrIn, syntax.DplIn:
		return guardRead
	}
	return guardWrite
}

// noteCd records a cd (or Set-Location) into the data directory or its approvals folder: a target whose place is
// known and lies there, or a target whose text names them (namesDataDir, namesApprovals), or a relative target into
// the approvals folder after a cd into the data directory. A folder named approvals anywhere else does not count.
// Once set, the marks stay for the rest of the call. It runs before the cd marks later relative paths as not known.
// main's reading judges the target as written; the added phase judges its second reading too (pathReadings), and a
// mark either sets is kept for the added phase's judgements after it.
func (s *scan) noteCd(args []string, baseDir string) {
	target := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if strings.TrimSpace(target) == "" || s.cwdInApprovals {
		return
	}
	if !s.extra {
		dataDir := s.dataDirCanon(baseDir)
		if s.placeKnown(target) && dataDir != "" {
			r, dd := foldPath(s.resolved(baseDir, target)), foldPath(dataDir)
			s.cwdInApprovals = inApprovals(r, dd)
			s.cwdInDataDir = s.cwdInDataDir || r == dd
		} else {
			s.cwdInApprovals = s.namesApprovals(target) || s.cwdInDataDir && startsWithApprovals(target)
			s.cwdInDataDir = s.cwdInDataDir || s.namesDataDir(target)
		}
		if s.psSpell && runtime.GOOS != "windows" && strings.Contains(target, `\`) {
			args := slices.Clone(args)
			s.later(func() { s.noteCd(args, baseDir) })
		}
		return
	}
	if !s.chargeReadings([]string{target}) {
		return
	}
	inDataDir, inApp := s.cwdInDataDir, false
	for _, t := range s.pathReadings(target) {
		d, a := s.cdMarks(baseDir, t)
		inDataDir, inApp = inDataDir || d, inApp || a
	}
	s.cwdInApprovals, s.cwdInDataDir = inApp, inDataDir
}

// cdMarks judges one reading of a cd target: whether it lies in the data directory, and whether in its approvals
// folder.
func (s *scan) cdMarks(baseDir, target string) (inDataDir, inApp bool) {
	dataDir := s.dataDirCanon(baseDir)
	if s.placeKnown(target) && dataDir != "" {
		r, dd := foldPath(s.resolved(baseDir, target)), foldPath(dataDir)
		return r == dd, inApprovals(r, dd)
	}
	return s.namesDataDir(target), s.namesApprovals(target) || s.cwdInDataDir && startsWithApprovals(target)
}

// namesApprovals reports whether the text p names the approvals folder of the data directory or a path in it: a
// folder named like it whose parent names the data directory (namesDataDir) or is spelled as the data directory.
// It judges text PowerShell names but opskit does not parse, where any mention counts.
func (s *scan) namesApprovals(p string) bool {
	if s.dataDir == "" {
		return false
	}
	comps := strings.Split(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/")
	for k := 1; k < len(comps); k++ {
		c := guardBase(comps[k])
		if c != ApprovalsDirName && !approvalsShortName.MatchString(c) {
			continue
		}
		prefix := strings.Join(comps[:k], "/")
		if s.namesDataDir(prefix) || foldPath(strings.TrimRight(path.Clean(prefix), "/")) == foldPath(strings.TrimRight(filepath.ToSlash(filepath.Clean(s.dataDir)), "/")) {
			return true
		}
	}
	return false
}
