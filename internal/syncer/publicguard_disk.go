package syncer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/text/unicode/norm"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// The file git judges must be the file on disk. Git is asked about a name; the file system may
// store that name otherwise (a case twin it treats as the same name, an 8.3 short name, a trailing
// dot or space Windows drops, another Unicode form), and then git's answers are about a file that
// does not exist while the one that does is published. So every part of the path, from the root to
// the target, must be stored under exactly the name judged: walk checks the parts that exist, place
// creates the ones that do not, empty, and checks what the system made, before content is written.

// emptyDigest is the digest of the empty placeholder place leaves for the write.
var emptyDigest = atomicfile.SHA256Hex(nil)

// walk checks, for each part of the path from the root to abs (the target included): the part is
// exactly the part of name (the slash path git is asked about) and in composed Unicode form; each
// folder strictly below the root is no submodule and holds no .git of its own; and, while the parts
// exist, the parent folder lists the part byte for byte. It stops checking names at the first part
// that does not exist yet: place creates the rest.
func (g *publicGuard) walk(name, abs string) (refusalKind, string) {
	rel, err := filepath.Rel(g.target.RepoRoot, abs)
	if err != nil {
		return kindPathRefused, ""
	}
	disk := strings.Split(rel, string(filepath.Separator))
	want := strings.Split(name, "/")
	if len(disk) != len(want) {
		return kindNameForm, ""
	}
	dir, present := g.target.RepoRoot, true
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
			case !(errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)):
				return kindPathRefused, ""
			}
		}
		p := filepath.Join(dir, part)
		if present && !g.listing(dir, false)[part] {
			_, err := os.Lstat(p)
			switch {
			case err == nil:
				return storedOtherwise(g.listing(dir, false), part)
			case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
				present = false
			default:
				return kindPathRefused, ""
			}
		}
		dir = p
	}
	return kindNone, ""
}

// storedOtherwise names how a part the file system finds, but does not list, is stored: a case
// twin when the listing holds the name in another letter case, otherwise another name.
func storedOtherwise(listed map[string]bool, part string) (refusalKind, string) {
	for n := range listed {
		if strings.EqualFold(n, part) {
			return kindCaseTwin, n + "\x00" + part
		}
	}
	return kindDiskName, part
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

// linkOnTheWay reports whether the root or a part on the way to abs is a link or a redirect: what
// tells a link refusal from any other refusal of the path check.
func linkOnTheWay(root, abs string) bool {
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return false
	}
	cur := root
	for i, part := range append([]string{""}, strings.Split(rel, string(filepath.Separator))...) {
		if i > 0 {
			cur = filepath.Join(cur, part)
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return true
		}
	}
	return false
}

// place is called for a private row that passed every check, right before its write. It creates
// each part of the path that does not exist yet, in order (a folder, then the target as an empty
// file, created exclusively), and after each one compares the parent's listing with the listing
// before: the one entry that appeared is what the system made, and it must be the part byte for
// byte. On a mismatch it removes that entry (only when it is the empty thing just made) and the
// parts made before it, and returns the row's refusal. Otherwise the change expects the empty
// placeholder (WriteAtomic's check), and content is written over the verified name. An empty folder
// or file publishes no text; private text is never on disk under a name not verified. made lists
// what place created, for unplace when the write fails.
func (g *publicGuard) place(it *PlanItem) (made []string, refusal PlanItem, refused bool) {
	if g == nil || !g.isPending(scopeKey{scope: it.Scope, lockKey: it.LockKey}) {
		return nil, PlanItem{}, false
	}
	p := g.pending[scopeKey{scope: it.Scope, lockKey: it.LockKey}]
	rel, err := filepath.Rel(g.target.RepoRoot, it.Change.Path)
	if err != nil {
		return nil, refusalItem(p, kindPathRefused, "", nil), true
	}
	parts := strings.Split(rel, string(filepath.Separator))
	dir := g.target.RepoRoot
	for i, part := range parts {
		path := filepath.Join(dir, part)
		if _, err := os.Lstat(path); err == nil {
			dir = path
			continue
		}
		leaf := i == len(parts)-1
		before := g.listing(dir, true)
		if before == nil {
			unplace(made)
			return nil, refusalItem(p, kindPathRefused, "", nil), true
		}
		var cerr error
		if leaf {
			var f *os.File
			if f, cerr = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); cerr == nil {
				cerr = f.Close()
			}
		} else {
			cerr = os.Mkdir(path, 0o755)
		}
		var appeared []string
		for n := range g.listing(dir, true) {
			if !before[n] {
				appeared = append(appeared, n)
			}
		}
		switch {
		case cerr == nil && len(appeared) == 1 && appeared[0] == part:
			made = append(made, path)
			if leaf {
				it.Change.ExpectedSHA256 = emptyDigest
			}
			dir = path
			continue
		case len(appeared) == 1:
			removeIfEmpty(filepath.Join(dir, appeared[0]))
		case len(appeared) == 0 && cerr == nil && leaf:
			// The system made something no listing shows (on Windows, "x:y" makes a stream of x):
			// the exclusive create made it, so it is the empty thing just made.
			removeIfEmpty(path)
		}
		unplace(made)
		if cerr != nil && len(appeared) == 0 {
			return nil, refusalItem(p, kindPathRefused, "", nil), true
		}
		stored := ""
		if len(appeared) == 1 {
			stored = appeared[0]
		}
		return nil, refusalItem(p, kindDiskName, part+"\x00"+stored, nil), true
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
