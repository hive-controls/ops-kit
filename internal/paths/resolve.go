package paths

import (
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const hostGOOS = runtime.GOOS

const (
	// MaxLinkHops is the most links one path may pass through before it is not understood (Linux stops at 40 too).
	MaxLinkHops = 40
	// DefaultMaxLookups is the lookup cap of a Canonicalizer whose Options set none: one decision's worth of
	// distinct lookups. A lookup already made by the same Canonicalizer is remembered and not charged again.
	DefaultMaxLookups = 128
	// DefaultTimeout is the time a caller that has no deadline of its own gives the lookups of one decision.
	DefaultTimeout = time.Second
	// maxPathBytes bounds the text of one path, as the longest path any supported system accepts.
	maxPathBytes = 32 << 10
	// maxStuckLookups is how many abandoned lookups (still running past their deadline) the process tolerates
	// before every Canonicalizer with a deadline answers ReasonDeadline at once instead of starting another.
	maxStuckLookups = 4
)

// stuckLookups counts the lookups, process-wide, that were abandoned at their deadline and have not finished. A
// hung local path (a dead disk, a driver that never answers) would otherwise cost every later call its whole
// deadline and one more blocked goroutine; a long-lived process (the MCP server, the syncer) stops asking instead.
// It goes down when an abandoned lookup finally returns.
var stuckLookups atomic.Int64

// Options configures a Canonicalizer. A Canonicalizer is made for one decision: its lookup budget and its deadline
// are the decision's, shared by every path it resolves.
type Options struct {
	// GOOS names the system whose path spelling is read; "" for the running one. A test sets it to read another
	// system's spellings; only the running system's file system can then be looked at.
	GOOS string
	// Cwd joins relative paths. It must itself be absolute; "" means a relative path is not understood.
	Cwd string
	// Home is what a leading "~" and "~/" mean. "" means "~" is not understood. Variables are not expanded here: a
	// shell walk knows which are quoted (ADR-0009 Decision 2.4), and a file may be named "$HOME".
	Home string
	// MaxLookups caps the distinct file-system lookups (Lstat, Readlink, 8.3 expansion) across the Canonicalizer's
	// life; 0 means DefaultMaxLookups.
	MaxLookups int
	// Deadline is when the decision must be made; zero means none. A path whose lookups are not done by then is
	// not understood, and the Canonicalizer makes no more lookups.
	Deadline time.Time
	// Memo, when set, holds the answers of lookups across Canonicalizers of one decision, so the same component is
	// looked at once per decision rather than once per path. Each Canonicalizer still has its own cap and
	// deadline, charged for the lookups it makes itself.
	Memo *Memo
}

// Memo remembers file-system answers for the Canonicalizers of one decision (Options.Memo). It is safe for the
// concurrent use an abandoned lookup can make of it.
type Memo struct {
	mu     sync.Mutex
	lstats map[string]lstatMemo
	links  map[string]linkMemo
	longs  map[string]linkMemo
	drives map[string]bool
	misses int

	defaults map[string][2]string // NewDefaultCanonicalizer's absolute working directory and home, by its argument

	// The mount table, read once for the decision's Canonicalizers (mountTable). The read holds no lock of the
	// Memo's: only walks on their own goroutines wait on it, never a walk from known answers alone (knownMounts).
	mountsOnce  sync.Once
	mountsKnown atomic.Bool
	mounts      []mountEntry
	mountsErr   error
}

// mountTable is the decision's mount table, read with read the first time a walk asks for it.
func (m *Memo) mountTable(read func() ([]mountEntry, error)) ([]mountEntry, error) {
	m.mountsOnce.Do(func() {
		m.mounts, m.mountsErr = read()
		m.mountsKnown.Store(true)
	})
	return m.mounts, m.mountsErr
}

// knownMounts is the mount table if it has been read, without waiting for a read under way.
func (m *Memo) knownMounts() ([]mountEntry, error, bool) {
	if !m.mountsKnown.Load() {
		return nil, nil, false
	}
	return m.mounts, m.mountsErr, true
}

// NewMemo returns an empty Memo.
func NewMemo() *Memo {
	return &Memo{lstats: map[string]lstatMemo{}, links: map[string]linkMemo{}, longs: map[string]linkMemo{}, drives: map[string]bool{}, defaults: map[string][2]string{}}
}

// Lookups is how many file-system lookups were made through the Memo (answers from memory are not counted).
func (m *Memo) Lookups() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.misses
}

func memoGet[V any](m *Memo, table map[string]V, k string) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := table[k]
	return v, ok
}

func memoPut[V any](m *Memo, table map[string]V, k string, v V, lookup bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	table[k] = v
	if lookup {
		m.misses++
	}
}

// Resolution is the answer for one path: either it is resolved, or it is not understood and says why.
type Resolution struct {
	// Path is the comparable path when Reason is ReasonNone: absolute, forward slashes, links resolved, Windows
	// names normalized, and in lower case on Windows and macOS (see Canonicalizer).
	Path string
	// Reason is ReasonNone when the path is resolved, else why it is not understood.
	Reason Reason
	// Detail names what was not understood, for a message.
	Detail string
	// Lexical is set when the path is not understood: the path as far as it was resolved followed by the
	// components not yet looked at, without any further lookup, so a caller that may only compare names can still
	// do that (a link to a network location named like a secret shows its target's name here).
	Lexical string
}

// Understood reports whether the path was resolved.
func (r Resolution) Understood() bool { return r.Reason == ReasonNone }

// A Canonicalizer turns path spellings into the form a policy compares against its protected set, with bounded
// work and without network I/O:
//
//  1. Spelling: forward slashes; \\?\ and \\.\ prefixes; MSYS (/c/..., /cygdrive/c/..., //c/...) and WSL (/mnt/c/...)
//     drive forms read as c:/... on Windows; a leading "~" expanded from the caller's home; a relative path
//     joined to the caller's working directory.
//  2. Windows names, per component: trailing dots and spaces stripped (not under \\?\); "::$DATA" stripped; any
//     other ':' after the drive, or a component of only dots and spaces, is not understood; an 8.3-shaped name
//     (a '~' and a digit) costs one counted GetLongPathName on a local volume.
//  3. Links: each component is looked at with Lstat and, if a link, Readlink, charged against the lookup cap, at
//     most MaxLinkHops links per path. ".." is applied after the components before it have been resolved, so
//     "link/.." names the parent of the link's target, not the directory holding the link. Components after
//     the first that does not exist are kept as written (a ".." back into the existing part resumes the lookups).
//     A lookup is made once per Canonicalizer: the same component met again (every path through a link walks its
//     directories again) is answered from memory and costs nothing.
//  4. No network lookup, ever. Before each lookup the path so far is checked: a UNC or //host path, a Windows
//     drive whose type is remote, and a Unix path at or under a mount where a lookup can wait on another host or
//     on a process that may never answer are never looked up, and neither is anything a link leads to there. Such
//     a path is not understood (ReasonNetwork). The mount table is read once, without waiting on any mount; when
//     it cannot be read, no Unix path can be shown local. See isNetworkFS for which mounts these are.
//  5. Case: lower-cased on Windows and macOS (folding only adds matches against a deny list); exact on Linux.
//
// A deadline is a backstop, not the bound: lookups run on a separate goroutine, and when the deadline passes
// before they finish the path is not understood (ReasonDeadline) and the goroutine is abandoned: it may stay
// blocked in a system call until the system answers. Abandoned lookups are counted process-wide; while
// maxStuckLookups of them are still running, a Canonicalizer with a deadline answers ReasonDeadline without
// starting another, and it resumes when they finish. A Canonicalizer makes no lookup after its deadline. A path
// whose every answer is known already (the memo's) needs no lookup, so it is resolved on the caller's goroutine.
//
// A Canonicalizer is not safe for concurrent use.
type Canonicalizer struct {
	goos     string
	win      bool
	cwd      spelled
	cwdProb  *problem
	hasCwd   bool
	home     string
	limit    int
	deadline time.Time
	fs       fsOps

	lookups atomic.Int64 // distinct lookups charged

	// The lookups' answers and the mount table, which may be shared by the Canonicalizers of one decision
	// (Options.Memo).
	memo *Memo

	// memoOnly: the walk under way may use only answers already known (the memo's, the mount table once read), and
	// makes no lookup; missed: it needed one that is not known, so it stopped and its answer is not used.
	memoOnly, missed bool

	// answers holds the Resolution of each path walked before, but a refusal by the lookup cap or the deadline. A
	// walk is a function of the path, of the Canonicalizer's fixed working directory and home, and of the Memo's
	// answers; an answer once in the Memo stays (every lookup's result is kept, an error too, and the mount table is
	// read once), so the same path walked again finds the same answers and gives the same Resolution. What is not
	// fixed is which answers the Memo holds: the decision's other Canonicalizers keep adding to it, so a walk the cap
	// stopped could resolve when made again, and is not kept (keep). Read after the deadline is checked, as for any
	// other path. Touched only on the caller's goroutine.
	answers map[string]Resolution

	// abandoned: a lookup of this Canonicalizer passed the deadline and was left running; every later call is refused
	// before anything else is read, whatever the clock says. Touched only on the caller's goroutine.
	abandoned bool
	// goWalks counts the walks made on their own goroutine: what the inline walk and answers save shows in it.
	goWalks int
}

type lstatMemo struct {
	info fs.FileInfo
	err  error
}

type linkMemo struct {
	target string
	err    error
}

// NewCanonicalizer returns a Canonicalizer that looks at the running system's file system.
func NewCanonicalizer(o Options) *Canonicalizer { return newCanonicalizer(o, hostFS(o.Deadline)) }

func newCanonicalizer(o Options, ops fsOps) *Canonicalizer {
	c := &Canonicalizer{goos: o.GOOS, home: o.Home, limit: o.MaxLookups, deadline: o.Deadline, fs: ops, memo: o.Memo}
	if c.memo == nil {
		c.memo = NewMemo()
	}
	if c.goos == "" {
		c.goos = hostGOOS
	}
	if c.limit <= 0 {
		c.limit = DefaultMaxLookups
	}
	c.win = c.goos == "windows"
	if o.Cwd != "" {
		c.hasCwd = true
		sp, prob := spellRaw(o.Cwd, c.goos)
		if prob == nil && c.win {
			prob = normalizeComps(&sp)
		}
		if prob == nil && (!sp.rooted || (c.win && sp.vol == "")) {
			prob = &problem{ReasonSyntax, "working directory is not absolute"}
		}
		c.cwd, c.cwdProb = sp, prob
	}
	return c
}

func (c *Canonicalizer) fold(s string) string {
	if foldsCase(c.goos) {
		return strings.ToLower(s)
	}
	return s
}

// Canonicalize resolves p. It never panics and never blocks past the deadline.
func (c *Canonicalizer) Canonicalize(p string) Resolution {
	late := func(detail string) Resolution {
		return Resolution{Reason: ReasonDeadline, Detail: detail, Lexical: c.lexical(p)}
	}
	if c.deadline.IsZero() {
		if r, ok := c.answers[p]; ok {
			return r
		}
		return c.keep(p, c.canon(p))
	}
	if c.abandoned {
		return late("a lookup did not finish before the deadline")
	}
	if stuckLookups.Load() >= maxStuckLookups {
		return late("lookups that passed their deadline are still stuck")
	}
	wait := time.Until(c.deadline)
	if wait <= 0 {
		return late("the deadline had passed")
	}
	if r, ok := c.answers[p]; ok {
		return r
	}
	// First on the caller's goroutine from known answers alone: a walk that makes no lookup cannot block, so it needs
	// no goroutine of its own. At the first answer it does not know it stops, having changed nothing (a lookup is
	// charged only when made), and the walk is made again from the start on its own goroutine.
	c.memoOnly = true
	r := c.canon(p)
	c.memoOnly = false
	if !c.missed {
		return c.keep(p, r)
	}
	c.missed = false
	c.goWalks++
	// state: 0 running, 1 finished in time, 2 abandoned.
	var state atomic.Int32
	done := make(chan Resolution, 1)
	go func() {
		r := c.canon(p)
		if !state.CompareAndSwap(0, 1) {
			stuckLookups.Add(-1) // abandoned earlier: it has finished now
		}
		done <- r
	}()
	fired, stop := deadlineTimer(wait)
	defer stop()
	select {
	case r := <-done:
		return c.keep(p, r)
	case <-fired:
		if state.CompareAndSwap(0, 2) {
			stuckLookups.Add(1)
			c.abandoned = true
			return late("a lookup did not finish before the deadline")
		}
		return c.keep(p, <-done) // it finished as the timer fired
	}
}

// deadlineTimer starts a call's wait for its deadline: a timer of d, and the function that stops it. It is
// time.NewTimer; a test gives it a timer of its own, to read what the wait was set to and to end it when the test
// chooses, instead of timing the call on the wall clock, which the machine decides.
var deadlineTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// keep records r as p's answer (answers) and returns it, unless the lookup cap or the deadline refused it: those
// depend on what the Memo holds and on the clock, which may yet change.
func (c *Canonicalizer) keep(p string, r Resolution) Resolution {
	if r.Reason == ReasonBudget || r.Reason == ReasonDeadline {
		return r
	}
	if c.answers == nil {
		c.answers = map[string]Resolution{}
	}
	c.answers[p] = r
	return r
}

// expand reads a leading "~" out of p.
func (c *Canonicalizer) expand(p string) (string, *problem) {
	if p == "" || p[0] != '~' {
		return p, nil
	}
	rest := p[1:]
	switch {
	case rest == "" || rest[0] == '/' || (c.win && rest[0] == '\\'):
		if c.home == "" {
			return "", &problem{ReasonSyntax, "\"~\" with no home directory"}
		}
		return c.home + rest, nil
	case c.home != "":
		return "", &problem{ReasonSyntax, "\"~user\" is not understood"}
	}
	return p, nil
}

// absolutize joins a relative spelling, or a Windows one rooted without a drive, to the working directory.
func (c *Canonicalizer) absolutize(sp spelled) (spelled, *problem) {
	switch {
	case sp.vol != "", sp.rooted && !c.win:
		return sp, nil
	case !c.hasCwd:
		return sp, &problem{ReasonSyntax, "relative path with no working directory"}
	case c.cwdProb != nil:
		return sp, c.cwdProb
	}
	if sp.rooted { // Windows \dir: on the working directory's drive
		sp.vol, sp.network = c.cwd.vol, c.cwd.network
		return sp, nil
	}
	out := c.cwd
	out.comps = append(append(make([]string, 0, len(c.cwd.comps)+len(sp.comps)), c.cwd.comps...), sp.comps...)
	return out, nil
}

// spellAbs is p read as an absolute, normalized spelling.
func (c *Canonicalizer) spellAbs(p string) (spelled, *problem) {
	if len(p) > maxPathBytes {
		return spelled{}, &problem{ReasonSyntax, "path is too long"}
	}
	text, prob := c.expand(p)
	if prob != nil {
		return spelled{}, prob
	}
	sp, prob := spellRaw(text, c.goos)
	if prob != nil {
		return sp, prob
	}
	if c.win {
		if prob = normalizeComps(&sp); prob != nil {
			return sp, prob
		}
	}
	return c.absolutize(sp)
}

// lexical is p's spelling without a lookup, as well as it can be read; for a path that is not understood before
// the walk starts.
func (c *Canonicalizer) lexical(p string) string {
	text, prob := c.expand(p)
	if prob != nil {
		text = p
	}
	sp, prob := spellRaw(text, c.goos)
	if prob != nil {
		return c.fold(strings.TrimSpace(p))
	}
	if c.win {
		_ = normalizeComps(&sp) // a component it rejects is left as written
	}
	if abs, prob := c.absolutize(sp); prob == nil {
		sp = abs
	}
	return c.fold(sp.join())
}

func (c *Canonicalizer) remote(vol string) bool {
	if !c.win || len(vol) != 2 || vol[1] != ':' || c.fs.remoteDrive == nil {
		return false
	}
	key := strings.ToLower(vol)
	if v, ok := memoGet(c.memo, c.memo.drives, key); ok {
		return v
	}
	if c.memoOnly {
		c.missed = true
		return true // stops the walk
	}
	v := c.fs.remoteDrive(key)
	memoPut(c.memo, c.memo.drives, key, v, false)
	return v
}

// onNetworkMount reports whether the absolute slash path p is at or under a mount where a lookup can wait on
// another host or on a process that may never answer, reading the decision's mount table the first time. An
// unreadable table counts as a mount: nothing can be shown local.
func (c *Canonicalizer) onNetworkMount(p string) (string, bool) {
	if c.win {
		return "", false
	}
	mounts, err, known := c.memo.knownMounts()
	if !known {
		if c.memoOnly {
			c.missed = true
			return "", true // stops the walk
		}
		mounts, err = c.memo.mountTable(func() ([]mountEntry, error) {
			if c.fs.mounts == nil {
				return nil, errors.New("no mount table")
			}
			return c.fs.mounts()
		})
	}
	if err != nil {
		return "the mount table could not be read, so no path can be shown local", true
	}
	if m, ok := underMount(p, mounts, c.goos == "darwin"); ok {
		return "under the " + m.fs + " mount at " + m.point, true
	}
	return "", false
}

// refusal says why nothing may be looked up at name under dest, or "" when it may. It is the one place the
// network is checked: before every lookup, and once more for a path that needs none. name is "" for the latter.
func (c *Canonicalizer) refusal(dest spelled, name string) (string, bool) {
	switch {
	case dest.network:
		return "a network path is not looked up", true
	case c.remote(dest.vol):
		return "a path on drive " + dest.vol + ", a network drive, is not looked up", true
	case !c.win && name != "":
		if why, bad := c.onNetworkMount(joinPath(dest.join(), name)); bad {
			return "a path " + why + " is not looked up", true
		}
	}
	return "", false
}

// spend charges one new lookup, or says why it may not. A walk from known answers alone (memoOnly) stops here when
// the lookup may be made: it is made, and charged, by the walk made again on its own goroutine.
func (c *Canonicalizer) spend() (Reason, string) {
	if !c.deadline.IsZero() && !time.Now().Before(c.deadline) {
		return ReasonDeadline, "the deadline passed"
	}
	if int(c.lookups.Load())+1 > c.limit {
		return ReasonBudget, "the lookup cap was reached"
	}
	if c.memoOnly {
		c.missed = true
		return ReasonLookup, "an answer not known yet"
	}
	c.lookups.Add(1)
	return ReasonNone, ""
}

// lstat is the file system's Lstat of lp, made once per Canonicalizer.
func (c *Canonicalizer) lstat(lp string) (fs.FileInfo, error, Reason, string) {
	if m, ok := memoGet(c.memo, c.memo.lstats, lp); ok {
		return m.info, m.err, ReasonNone, ""
	}
	if r, d := c.spend(); r != ReasonNone {
		return nil, nil, r, d
	}
	info, err := c.fs.lstat(lp)
	memoPut(c.memo, c.memo.lstats, lp, lstatMemo{info, err}, true)
	return info, err, ReasonNone, ""
}

// readlink is the file system's Readlink of lp, made once per Canonicalizer.
func (c *Canonicalizer) readlink(lp string) (string, error, Reason, string) {
	if m, ok := memoGet(c.memo, c.memo.links, lp); ok {
		return m.target, m.err, ReasonNone, ""
	}
	if r, d := c.spend(); r != ReasonNone {
		return "", nil, r, d
	}
	target, err := c.fs.readlink(lp)
	memoPut(c.memo, c.memo.links, lp, linkMemo{target, err}, true)
	return target, err, ReasonNone, ""
}

// longName is the file system's long form of the 8.3 path lp, made once per Canonicalizer.
func (c *Canonicalizer) longName(lp string) (string, error, Reason, string) {
	if m, ok := memoGet(c.memo, c.memo.longs, lp); ok {
		return m.target, m.err, ReasonNone, ""
	}
	if r, d := c.spend(); r != ReasonNone {
		return "", nil, r, d
	}
	long, err := c.fs.longName(lp)
	memoPut(c.memo, c.memo.longs, lp, linkMemo{long, err}, true)
	return long, err, ReasonNone, ""
}

// cleanDotDot applies ".." lexically to comps.
func cleanDotDot(comps []string) []string {
	out := comps[:0:0]
	for _, c := range comps {
		if c == ".." {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, c)
	}
	return out
}

func notExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}

// canon is Canonicalize without the deadline goroutine.
func (c *Canonicalizer) canon(p string) Resolution {
	var (
		dest    spelled  // the resolved part: no link in it
		rest    []string // the components still to look at, next last
		cur     string   // the component being looked at, when pending
		walking bool     // dest, rest and cur describe the walk
		pending bool
	)
	fail := func(r Reason, detail string) Resolution {
		res := Resolution{Reason: r, Detail: detail}
		if !walking {
			res.Lexical = c.lexical(p)
			return res
		}
		// Where the walk got to, then what it had not looked at: for a link already followed, the link's target.
		comps := append([]string(nil), dest.comps...)
		if pending {
			comps = append(comps, cur)
		}
		for i := len(rest) - 1; i >= 0; i-- {
			comps = append(comps, rest[i])
		}
		via := dest
		via.comps = cleanDotDot(comps)
		res.Lexical = c.fold(via.join())
		return res
	}

	sp, prob := c.spellAbs(p)
	if prob != nil {
		return fail(prob.reason, prob.detail)
	}
	dest = spelled{vol: sp.vol, rooted: true, verbatim: sp.verbatim, network: sp.network}
	rest = make([]string, len(sp.comps))
	for i, comp := range sp.comps {
		rest[len(sp.comps)-1-i] = comp
	}
	walking = true
	lexicalOnly, existDepth, hops := false, 0, 0
	for len(rest) > 0 {
		name := rest[len(rest)-1]
		rest = rest[:len(rest)-1]
		cur, pending = name, true
		if name == ".." {
			if n := len(dest.comps); n > 0 {
				dest.comps = dest.comps[:n-1]
			}
			if lexicalOnly && len(dest.comps) <= existDepth {
				lexicalOnly = false // back in the part that exists: its links count again
			}
			pending = false
			continue
		}
		if lexicalOnly {
			dest.comps = append(dest.comps, name)
			pending = false
			continue
		}
		if why, bad := c.refusal(dest, name); bad {
			return fail(ReasonNetwork, why)
		}
		base := dest.join()
		if c.win && isShortName(name) {
			if c.fs.longName == nil {
				return fail(ReasonName, "an 8.3 name cannot be expanded here")
			}
			long, err, r, d := c.longName(c.lookupPath(dest, joinPath(base, name)))
			switch {
			case r != ReasonNone:
				return fail(r, d)
			case err == nil:
				name = path.Base(long)
				cur = name
			case notExist(err):
			default:
				return fail(ReasonName, "an 8.3 name could not be expanded: "+err.Error())
			}
		}
		lp := c.lookupPath(dest, joinPath(base, name))
		fi, err, r, d := c.lstat(lp)
		if r != ReasonNone {
			return fail(r, d)
		}
		if err != nil {
			lexicalOnly, existDepth = true, len(dest.comps)
			dest.comps = append(dest.comps, name)
			pending = false
			continue
		}
		mode := fi.Mode()
		isLink := mode&fs.ModeSymlink != 0
		// Go reports a Windows junction or other reparse point that is not a symbolic link as irregular: it may
		// still lead elsewhere, so one counted Readlink says.
		maybeLink := !isLink && c.win && mode&fs.ModeIrregular != 0
		if isLink || maybeLink {
			target, err, r, d := c.readlink(lp)
			if r != ReasonNone {
				return fail(r, d)
			}
			switch {
			case err != nil && isLink:
				return fail(ReasonLookup, "a link could not be read: "+err.Error())
			case err == nil:
				if hops++; hops > MaxLinkHops {
					return fail(ReasonBudget, "more than 40 link hops")
				}
				tsp, prob := spellRaw(target, c.goos)
				if prob == nil && c.win {
					prob = normalizeComps(&tsp)
				}
				if prob != nil {
					return fail(prob.reason, "link target: "+prob.detail)
				}
				// Follow the link: its target replaces it. Whether the target may be looked up is decided by
				// the check before the next lookup, so the target is never touched.
				if tsp.rooted {
					vol, network := tsp.vol, tsp.network
					if vol == "" && c.win { // \dir: on the link's drive
						vol, network = dest.vol, dest.network
					}
					dest = spelled{vol: vol, rooted: true, verbatim: tsp.verbatim, network: network}
				}
				for i := len(tsp.comps) - 1; i >= 0; i-- {
					rest = append(rest, tsp.comps[i])
				}
				pending = false
				continue
			}
		}
		if !mode.IsDir() && len(rest) > 0 {
			lexicalOnly, existDepth = true, len(dest.comps)
		}
		dest.comps = append(dest.comps, name)
		pending = false
	}
	if why, bad := c.refusal(dest, ""); bad { // a path that needed no lookup: a bare //host or network drive root
		return fail(ReasonNetwork, why)
	}
	return Resolution{Path: c.fold(dest.join())}
}

func joinPath(base, name string) string {
	if strings.HasSuffix(base, "/") {
		return base + name
	}
	return base + "/" + name
}

// lookupPath is the text handed to the file system for the component at full (a slash path): a verbatim Windows
// path keeps its \\?\ prefix, so Win32 does not strip the dots and spaces it was given.
func (c *Canonicalizer) lookupPath(dest spelled, full string) string {
	if c.win && dest.verbatim {
		return "//?/" + full
	}
	return full
}
