package syncer

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/text/unicode/norm"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// The file git judges must be the file on disk. Git is asked about a name; the file system may
// store that name otherwise (a case twin it treats as the same name, an 8.3 short name, a trailing
// dot or space Windows drops, another Unicode form), and then git's answers are about a file that
// does not exist while the one that does is published. So every part of the path, from the root to
// the target, must be stored under exactly the name judged: walk predicts it from the parts that
// exist when the plan is made, and place checks every part against a fresh listing right before the
// write, creating the missing ones empty, so a folder made earlier in the same sync is checked too.

// emptyDigest is the digest of the empty placeholder place leaves for the write.
var emptyDigest = atomicfile.SHA256Hex(nil)

// missing reports an error that means the entry is not there (yet).
func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// slashRel is dir as a slash path relative to base ("" for base itself), for a refusal to name.
func slashRel(base, dir string) string {
	rel, err := filepath.Rel(base, dir)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

// folderTrouble names why looking up an entry in dir failed: a folder opskit may not read or
// write, or (any other error, such as a syntax the system refuses) a name it cannot look up.
func folderTrouble(err error, base, dir string) (refusalKind, string) {
	if errors.Is(err, fs.ErrPermission) {
		return kindUnreadable, slashRel(base, dir)
	}
	return kindNameRefused, ""
}

// walk checks, for each part of the path from base to abs (the target included): the part is
// exactly the part of name (the slash path git is asked about) and in composed Unicode form; each
// folder strictly below base is no submodule and holds no .git of its own; and, while the parts
// exist, the parent folder lists the part byte for byte. It stops checking names at the first part
// that does not exist yet: place creates the rest. The listings are the ones read for the plan.
func (g *publicGuard) walk(base, name, abs string) (refusalKind, string) {
	rel, err := filepath.Rel(base, abs)
	if err != nil {
		return kindPathRefused, ""
	}
	disk := strings.Split(rel, string(filepath.Separator))
	want := strings.Split(name, "/")
	if len(disk) != len(want) {
		return kindNameForm, ""
	}
	dir, present := base, true
	for i, part := range disk {
		if part != want[i] || !norm.NFC.IsNormalString(part) {
			return kindNameForm, ""
		}
		if i > 0 {
			// git check-ignore fails inside a submodule, and this repository's exclude block does not
			// reach a nested one.
			if g.isTracked(strings.Join(want[:i], "/")) {
				return kindOtherRepo, ""
			}
			switch _, err := os.Lstat(filepath.Join(dir, ".git")); {
			case err == nil:
				return kindOtherRepo, ""
			case !missing(err):
				return folderTrouble(err, base, dir)
			}
		}
		p := filepath.Join(dir, part)
		if present {
			listed := g.listing(dir, false)
			if listed == nil {
				return kindUnreadable, slashRel(base, dir)
			}
			if !listed[part] {
				switch _, err := os.Lstat(p); {
				case err == nil:
					return g.storedOtherwise(dir, part, listed)
				case missing(err):
					present = false
				default:
					return folderTrouble(err, base, dir)
				}
			}
		}
		dir = p
	}
	return kindNone, ""
}

// storedOtherwise names how dir stores part, which the file system finds there but dir does not
// list: the listed entry that is the same file. When that entry is on the way to another row of this
// sync, two skills or agents have names the system treats as one; otherwise a case twin (only the
// letter case differs) or another name (a short name, a dropped trailing dot or space).
func (g *publicGuard) storedOtherwise(dir, part string, listed map[string]bool) (refusalKind, string) {
	stored := ""
	if info, err := os.Lstat(filepath.Join(dir, part)); err == nil {
		for n := range listed {
			if other, err := os.Lstat(filepath.Join(dir, n)); err == nil && os.SameFile(info, other) {
				stored = n
				break
			}
		}
	}
	for n := range listed {
		if stored == "" && strings.EqualFold(n, part) {
			stored = n
		}
	}
	switch {
	case stored != "" && g.planned[filepath.Join(dir, stored)]:
		return kindNameClash, stored + "\x00" + part
	case stored != "" && strings.EqualFold(stored, part):
		return kindCaseTwin, stored + "\x00" + part
	}
	return kindDiskName, part + "\x00" + stored
}

// listing returns the names dir holds, read once per run unless fresh; nil when dir cannot be read.
func (g *publicGuard) listing(dir string, fresh bool) map[string]bool {
	if l, ok := g.listings[dir]; ok && !fresh {
		return l
	}
	var l map[string]bool
	if f, err := os.Open(dir); err == nil {
		names, err := f.Readdirnames(-1)
		_ = f.Close()
		if err == nil {
			l = make(map[string]bool, len(names))
			for _, n := range names {
				l[n] = true
			}
		}
	}
	g.listings[dir] = l
	return l
}

// pathTrouble says why the path check refused the way from base to abs: a link or a redirect on
// the way (base itself only when it is a symbolic link: the caller chose it), a folder opskit may
// not read, a name the system cannot look up or opskit's check does not accept (such as a $), or,
// when the check refuses base's own path, that path.
func pathTrouble(base, abs string) (refusalKind, string) {
	rel, err := filepath.Rel(base, abs)
	if err != nil {
		return kindPathRefused, ""
	}
	cur := base
	for i, part := range append([]string{""}, strings.Split(rel, string(filepath.Separator))...) {
		if i > 0 {
			cur = filepath.Join(cur, part)
		}
		info, err := os.Lstat(cur)
		if missing(err) {
			break
		}
		if err != nil {
			return folderTrouble(err, base, filepath.Dir(cur))
		}
		if info.Mode()&os.ModeSymlink != 0 || (i > 0 && info.Mode()&os.ModeIrregular != 0) {
			return kindLink, ""
		}
	}
	if _, err := paths.ContainPath(base, filepath.Join(base, "x")); err != nil {
		return kindPathRefused, ""
	}
	return kindNameRefused, ""
}

// symlinkOnTheWay reports whether a part between root and abs is a symbolic link: git records it as
// a link and publishes nothing it leads to (a junction, though, git walks into).
func symlinkOnTheWay(root, abs string) bool {
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return false
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// located is where a folder lies relative to the repository: below base, a folder that is the
// root, at the slash path rel.
type located struct {
	base, rel string
	ok        bool
}

// insideDir finds, by the file system's identity and never by spelling, the folder that is the root
// on the way to dir: it walks up dir's folders and compares each one that exists with the root
// (os.SameFile); where a folder is a link it goes on from the folder the link leads to, since what
// lies below the link lies there. Answers are kept per folder; hops bounds a chain of links.
func (g *publicGuard) insideDir(dir string, hops int) located {
	if l, ok := g.dirs[dir]; ok {
		return l
	}
	var l located
	if g.rootInfo == nil || hops > 40 {
		return l
	}
	info, err := os.Lstat(dir)
	if err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		if to, rerr := os.Readlink(dir); rerr == nil {
			if !filepath.IsAbs(to) {
				to = filepath.Join(filepath.Dir(dir), to)
			}
			l = g.insideDir(filepath.Clean(to), hops+1)
			g.dirs[dir] = l
			return l
		}
	}
	if err == nil && os.SameFile(info, g.rootInfo) {
		l = located{base: dir, ok: true}
	} else if parent := filepath.Dir(dir); parent != dir {
		if up := g.insideDir(parent, hops); up.ok {
			l = located{base: up.base, rel: path.Join(up.rel, filepath.Base(dir)), ok: true}
		}
	}
	g.dirs[dir] = l
	return l
}

// locate says whether the file the writer writes for abs is a file of the repository as git sees
// it, and under which name. The file is the one atomicfile.ResolveWriteTarget names, the function
// WriteAtomic itself calls: a symbolic link at abs is followed (linked), so a machine file linked
// into the repository is judged as the repository's file. A link that leads nowhere is not located:
// the writer refuses that write, and nothing is written. The file is then a file of the repository
// when spelled below the root as given with no symbolic link on the way (git walks into a junction
// and publishes what it leads to), or below a folder that is the root by identity (a home folder
// reached through a link, a short name or another letter case). name is the slash path from base.
func (g *publicGuard) locate(abs string) (base, name string, linked, ok bool) {
	to, err := atomicfile.ResolveWriteTarget(abs)
	if err != nil {
		return "", "", false, false
	}
	linked = to != abs
	if rel, ok := g.below(to); ok && !symlinkOnTheWay(g.target.RepoRoot, to) {
		return g.target.RepoRoot, rel, linked, true
	}
	if l := g.insideDir(filepath.Dir(to), 0); l.ok {
		return l.base, path.Join(l.rel, filepath.Base(to)), linked, true
	}
	return "", "", false, false
}

// place is called for a private row that passed every check, right before its write. For each part
// of the path, in order, it reads the parent's listing fresh: a part that exists must be listed
// byte for byte (a folder an earlier row of this sync made under a name the system treats as the
// same refuses the row here); a part that does not exist is created (a folder, then the target as
// an empty file, created exclusively), and the one entry that appeared must be the part byte for
// byte. On a mismatch it removes what it created (only while empty) and returns the row's refusal.
// Otherwise the change expects the empty placeholder (WriteAtomic's check), and content is written
// over the verified name. made lists what place created, for unplace when the write fails.
func (g *publicGuard) place(it *PlanItem) (made []string, refusal PlanItem, refused bool) {
	if g == nil {
		return nil, PlanItem{}, false
	}
	p, ok := g.pending[scopeKey{scope: it.Scope, lockKey: it.LockKey}]
	if !ok {
		return nil, PlanItem{}, false
	}
	fail := func(kind refusalKind, rule string) ([]string, PlanItem, bool) {
		unplace(made)
		return nil, refusalItem(p, kind, rule, nil), true
	}
	parts := strings.Split(p.name, "/")
	dir := p.base
	for i, part := range parts {
		path := filepath.Join(dir, part)
		before := g.listing(dir, true)
		if before == nil {
			return fail(kindUnreadable, slashRel(p.base, dir))
		}
		if _, err := os.Lstat(path); err == nil {
			if !before[part] {
				return fail(g.storedOtherwise(dir, part, before))
			}
			dir = path
			continue
		}
		leaf := i == len(parts)-1
		var cerr error
		if leaf {
			var f *os.File
			if f, cerr = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); cerr == nil {
				cerr = f.Close()
			}
		} else {
			cerr = os.Mkdir(path, 0o755)
		}
		after := g.listing(dir, true)
		var appeared []string
		for n := range after {
			if !before[n] {
				appeared = append(appeared, n)
			}
		}
		if cerr == nil && len(appeared) == 1 && appeared[0] == part {
			made = append(made, path)
			if leaf {
				it.Change.ExpectedSHA256 = emptyDigest
			}
			dir = path
			continue
		}
		if cerr == nil {
			// Remove what this create made, wherever the system put it: the one entry that appeared
			// (the system's own name for it) and the asked name (on Windows, "x:y" with an x already
			// there is a stream of x, which no listing shows).
			if len(appeared) == 1 {
				removeIfEmpty(filepath.Join(dir, appeared[0]))
			}
			removeIfEmpty(path)
		}
		switch {
		case after == nil:
			return fail(kindUnreadable, slashRel(p.base, dir))
		case cerr != nil && len(appeared) == 0:
			return fail(folderTrouble(cerr, p.base, dir))
		}
		stored := ""
		if len(appeared) == 1 {
			stored = appeared[0]
		}
		return fail(kindDiskName, part+"\x00"+stored)
	}
	return made, PlanItem{}, false
}

// unplace removes, newest first, what place made: the placeholder only while it is still empty, a
// folder only while it is empty.
func unplace(made []string) {
	for i := len(made) - 1; i >= 0; i-- {
		removeIfEmpty(made[i])
	}
}

// removeIfEmpty removes path when it is an empty file or an empty folder (os.Remove refuses a
// folder that is not empty).
func removeIfEmpty(path string) {
	info, err := os.Lstat(path)
	if err != nil || (info.Mode().IsRegular() && info.Size() != 0) || (!info.Mode().IsRegular() && !info.IsDir()) {
		return
	}
	_ = os.Remove(path)
}
