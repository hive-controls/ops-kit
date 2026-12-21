package policy

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// The added phase. This version judges more than main did (linked names, a second reading of a PowerShell "\" path,
// the overrides folder itself, more writers, ext:: programs, settings main stopped before), and it may only add
// findings to main's. So main's reading of a call runs first and alone, as main runs it: its resolver sees exactly
// main's calls in main's order, with main's lookup cap and deadline. Each added judgement is queued with the state
// the walk had at that point, and the queue runs after the whole call is read, with a resolver of its own (its own
// Canonicalizers, memo, cap and deadline). Its findings come after main's, so main's reason for a refusal stays first.
//
// Where a path could not be resolved in full, judging it by its text alone may miss a link (main's resolver stops
// after DefaultMaxLookups lookups, or at its deadline). So the added phase resolves again, on its own budget, every
// write, link operand and guard-named operand of the call, and when it cannot finish one either, or reaches its own
// cap on paths, the call is refused as too large to read (analysis-budget), never allowed.

// addedMaxPaths caps the paths the added phase judges in one call, each once (judged); a path judged again
// costs nothing. Past it a write or link operand left unjudged refuses the call. It is twice the 4,096 names
// one glob lists at most (globOne): a call that removes two full listings is judged (each listed name is one write,
// and a glob word whose listed names are all judged as writes is read but not counted again: inFull); three are
// refused, and so is a copy, move or link of two, which writes each listed name and a name for it at the destination.
// Glob words not counted again are bounded by addedMaxLookups and addedTimeout instead.
const addedMaxPaths = 8192

// addedMaxLookups caps the file-system lookups of one added Canonicalizer: two for each path the phase may count, so
// the counted paths alone do not reach it; the free reads (inFull), which are not counted, can, and a call they take
// past it is refused as too large to read. A lookup costs about 45 µs on Windows (measured: 4,096 existing
// names in 0.17–0.19 s) and less elsewhere. A variable only so that a test can make a resolution stop part way.
var addedMaxLookups = 2 * addedMaxPaths

// addedTimeout is the added phase's deadline: past it, the same rule as past the caps, with its own reason
// (analysisTimeReason). It is the deadline main's own resolver has (paths.DefaultTimeout): the full cap of paths
// takes about 0.4 s on an idle Windows machine, so the margin covers a disk or machine a few times slower. A variable
// only so that a test can count judged paths without the clock deciding.
var addedTimeout = paths.DefaultTimeout

// analysisTimeReason is the reason of an analysis-budget refusal the added phase's deadline caused: the command may
// be small, so the count refusals' text would mislead.
const analysisTimeReason = "the command took too long for opskit to read in full (its limit is 1 second); split it into smaller commands, or run it yourself"

// addedPhase is the state of the added phase for one decision.
type addedPhase struct {
	jobs []addedJob

	canons         map[string]*paths.Canonicalizer
	memo           *paths.Memo
	deadline       time.Time
	dataDirC       string
	dataDirPartial bool                // the data directory could not be resolved in full
	ovFolder       map[string][]string // the overrides folders' comparable forms, by working directory: resolved once

	// mainRes holds main's finished resolutions (baseDir, path): the added phase reads them instead of looking again.
	mainRes map[string]string
	// globs holds the glob listings of the call, by pattern: main's are reused, not listed again; cut holds the
	// patterns whose listing stopped at 4,096 names.
	globs map[string][]string
	cut   map[string]bool

	judged     map[judgedKey]judgedResult // (kind, place, path, state) already judged in the added phase
	paths      int                        // paths judged
	unfinished bool                       // a resolution of the judgement under way stopped at the cap or the deadline
	refuse     bool                       // a write, link or guard-named operand could not be judged: the call is refused
	late       bool                       // the deadline stopped a judgement or a resolution (analysisTimeReason)

	// What the queued jobs changed of the walk's state, kept for the jobs after them.
	moved, inDataDir, inApprovals bool
}

// addedJob is one queued judgement and the walk's state when it was queued.
type addedJob struct {
	run   func()
	state walkState
}

// walkState is what of the walk's state a judgement reads.
type walkState struct {
	psSpell, noBraces, psNames, cwdMoved, cwdInDataDir, cwdInApprovals, psUnreadRefused bool
}

func (s *scan) walkState() walkState {
	return walkState{s.psSpell, s.noBraces, s.psNames, s.cwdMoved, s.cwdInDataDir, s.cwdInApprovals, s.psUnreadRefused}
}

func (s *scan) setWalkState(w walkState) {
	s.psSpell, s.noBraces, s.psNames, s.cwdMoved, s.cwdInDataDir, s.cwdInApprovals, s.psUnreadRefused =
		w.psSpell, w.noBraces, w.psNames, w.cwdMoved, w.cwdInDataDir, w.cwdInApprovals, w.psUnreadRefused
}

func (s *scan) phase() *addedPhase {
	if s.x == nil {
		s.x = &addedPhase{mainRes: map[string]string{}, globs: map[string][]string{}, cut: map[string]bool{}}
	}
	return s.x
}

// later queues an added judgement; inside the added phase it runs at once.
func (s *scan) later(run func()) {
	if s.extra {
		run()
		return
	}
	x := s.phase()
	x.jobs = append(x.jobs, addedJob{run: run, state: s.walkState()})
}

// runAdded runs the queued judgements after main's reading of the call, in the order they were queued.
func (s *scan) runAdded() {
	if s.x == nil || len(s.x.jobs) == 0 || s.overBudget {
		return // a call over the analysis budget is refused already
	}
	x := s.x
	x.canons, x.memo, x.deadline = map[string]*paths.Canonicalizer{}, paths.NewMemo(), time.Now().Add(addedTimeout)
	x.judged, x.ovFolder = map[judgedKey]judgedResult{}, map[string][]string{}
	s.extra = true
	after := s.walkState()
	for _, j := range x.jobs {
		st := j.state
		st.cwdMoved, st.cwdInDataDir, st.cwdInApprovals = st.cwdMoved || x.moved, st.cwdInDataDir || x.inDataDir, st.cwdInApprovals || x.inApprovals
		s.setWalkState(st)
		j.run()
		x.moved, x.inDataDir, x.inApprovals = x.moved || s.cwdMoved, x.inDataDir || s.cwdInDataDir, x.inApprovals || s.cwdInApprovals
		if s.stop() {
			break
		}
	}
	s.setWalkState(after)
	s.extra = false
	if x.refuse && !s.overBudget {
		s.overBudget = true
		reason := analysisBudgetReason
		if x.late {
			reason = analysisTimeReason
		}
		s.add(&ruleFinding{RuleID: ruleAnalysisBudget, Reason: reason})
	}
}

// addedCanon is the added phase's Canonicalizer for baseDir.
func (x *addedPhase) canon(baseDir string) *paths.Canonicalizer {
	if c, ok := x.canons[baseDir]; ok {
		return c
	}
	cwd := baseDir
	if abs, err := filepath.Abs(cwd); err == nil && cwd != "" {
		cwd = abs
	}
	home, _ := os.UserHomeDir()
	c := paths.NewCanonicalizer(paths.Options{Cwd: cwd, Home: home, MaxLookups: addedMaxLookups, Deadline: x.deadline, Memo: x.memo})
	x.canons[baseDir] = c
	return c
}

// judgedResult is the outcome of one added judgement, kept for the same path judged again.
type judgedResult struct {
	what string
	hit  bool
}

// judgedKey names one added judgement: its kind (the write's flags, or a read), the state it is read in, the working
// directory and the path.
type judgedKey struct {
	kind, state   uint8
	baseDir, path string
}

// key is the judged memo's key for a judgement of kind of p in the walk's present state.
func (s *scan) key(kind uint8, baseDir, p string) judgedKey {
	var st uint8
	for i, f := range []bool{s.psSpell, s.noBraces, s.cwdMoved, s.cwdInDataDir, s.cwdInApprovals} {
		if f {
			st |= 1 << i
		}
	}
	return judgedKey{kind, st, baseDir, p}
}

// judged runs the added judgement of one path once per key: a path judged before in the same state gives the same
// result without being judged again. Past the phase's caps it judges nothing, and marks the call for refusal when
// must is set; after a judgement that found nothing, a resolution it could not finish does the same. Once the call is
// marked for refusal nothing more is judged (stop). A free judgement (a glob word whose names are all judged as
// writes: inFull) is not counted and passes the cap on paths, not the deadline: there is one per word of the text.
func (s *scan) judged(k judgedKey, must, free bool, judge func() (string, bool)) (string, bool) {
	x := s.x
	if r, ok := x.judged[k]; ok {
		return r.what, r.hit
	}
	if x.refuse {
		return "", false
	}
	if !free && x.paths >= addedMaxPaths || !time.Now().Before(x.deadline) {
		x.refuse = x.refuse || must
		x.late = x.late || must && (free || x.paths < addedMaxPaths)
		return "", false
	}
	if !free {
		x.paths++
	}
	x.unfinished = false
	what, hit := judge()
	if !hit && x.unfinished && must {
		x.refuse = true
	}
	x.judged[k] = judgedResult{what, hit}
	return what, hit
}

// stop reports that the added phase need judge nothing more: the call is refused already.
func (s *scan) stop() bool { return s.extra && (s.x.refuse || s.overBudget) }

// addedWrite judges a write in the added phase, once per path and state; an operand it could not resolve in full,
// or could not judge at all, refuses the call.
func (s *scan) addedWrite(baseDir string, w written) (string, bool) {
	return s.judged(s.writeKey(baseDir, w), true, false, func() (string, bool) { return s.judgeWrite(baseDir, w) })
}

// writeKey is the judged memo's key for a write judged in the added phase.
func (s *scan) writeKey(baseDir string, w written) judgedKey {
	var kind uint8 = 1 << 5
	for i, f := range []bool{w.linked, w.makes, w.into, w.creates, w.expanded} {
		if f {
			kind |= 1 << i
		}
	}
	if w.tree {
		kind |= 1 << 7
	}
	return s.key(kind, baseDir, w.path)
}

// overCapByWords reports, before its writes are even listed, that a command that removes, moves or links each of its
// operands names more distinct plain operands (no glob, no brace, no option) than the paths left under the cap, and
// marks the call for refusal. Each such operand is a write of its own, so the cap is passed whatever the writes are;
// one word is kept in hand for a destination.
func (s *scan) overCapByWords(norm string, args []string) bool {
	switch norm {
	case "rm", "del", "erase", "rmdir", "rd", "unlink", "shred", "remove-item", "ri",
		"mv", "move", "move-item", "mi", "ln", "link":
	case "cp":
		if !cpLinks(args) {
			return false
		}
	default:
		return false
	}
	left := addedMaxPaths - s.x.paths
	if len(args) <= left+1 {
		return false
	}
	seen := map[string]bool{}
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && !strings.ContainsAny(a, "*?[{") {
			seen[a] = true
		}
	}
	if len(seen) > left+1 {
		s.x.refuse = true
		return true
	}
	return false
}

// overCap reports, before any of them is judged, that the paths one command leaves to judge (each write, and each
// guard-named read, not judged before in the call, and not free: inFull) would pass addedMaxPaths, and marks the call
// for refusal: the refusal the cap would give after the work, given before it.
func (s *scan) overCap(baseDir string, ws []written, reads []string, free map[string]bool) bool {
	x := s.x
	left := addedMaxPaths - x.paths
	seen := map[judgedKey]bool{}
	over := func(k judgedKey) bool {
		if _, done := x.judged[k]; !done {
			seen[k] = true
		}
		return len(seen) > left
	}
	for _, w := range ws {
		if over(s.writeKey(baseDir, w)) {
			x.refuse = true
			return true
		}
	}
	for _, p := range reads {
		if readNamesGuard(p) && !free[p] && over(s.key(1<<6, baseDir, p)) {
			x.refuse = true
			return true
		}
	}
	return false
}

// addedRead judges a read in the added phase. Only a guard-named operand reads a guard file (judgeReadAs): any other
// is judged by its text alone, with no lookup and not counted; a guard-named one once per path and state, and one
// that could not be resolved refuses the call. A free read (inFull) is judged the same way, but not counted.
func (s *scan) addedRead(baseDir, p string, free bool) (string, bool) {
	if !readNamesGuard(p) {
		return s.judgeRead(baseDir, p)
	}
	return s.judged(s.key(1<<6, baseDir, p), true, free, func() (string, bool) { return s.judgeRead(baseDir, p) })
}

// inFull returns the guard-named glob words of reads whose names, in every reading, are all among the writes ws, from
// listings none of which stopped at 4,096 names (globOne): free reads, still judged as reads but not counted at the
// cap, so a call that removes two full listings is judged in full. The word itself is still read: Go's listing
// matches case where PowerShell does not, and some writes (into, makes) are judged more weakly than a read. A word of
// a cut listing is not free: judged and counted.
func (s *scan) inFull(baseDir string, ws []written, reads []string) map[string]bool {
	var written, free map[string]bool
	for _, p := range reads {
		if !strings.ContainsAny(p, "*?[") || !readNamesGuard(p) {
			continue
		}
		if written == nil {
			written = make(map[string]bool, len(ws))
			for _, w := range ws {
				written[w.path] = true
			}
		}
		if s.listedInFull(baseDir, p, written) {
			if free == nil {
				free = map[string]bool{}
			}
			free[p] = true
		}
	}
	return free
}

// listedInFull reports that every name word stands for, in every reading (as expandNames lists them), is in written,
// and that no listing of it was cut.
func (s *scan) listedInFull(baseDir, word string, written map[string]bool) bool {
	alts := []string{word}
	if !s.noBraces {
		alts = expandBraces(word, 64)
	}
	for _, alt := range alts {
		for i, r := range s.pathReadings(alt) {
			names, listed, cut := s.globOne(baseDir, r)
			if cut {
				return false
			}
			if i > 0 && !listed { // a second reading that lists nothing names nothing (expandNames)
				continue
			}
			for _, n := range names {
				if !written[n] {
					return false
				}
			}
		}
	}
	return true
}

// holdsGuarded judges a folder whose whole tree a copy links (tree): one above the data directory or the overrides
// folder holds it, so its files would get second names outside the guard. The data directory, the approvals folder
// and the overrides folder themselves are judged as any linked name is (judgeWriteMain, isOverridesFolder).
func (s *scan) holdsGuarded(baseDir, p string) (string, bool) {
	if !s.placeKnown(p) {
		return "", false
	}
	r := foldPath(s.resolved(baseDir, p)) + "/"
	if dd := s.dataDirCanon(baseDir); dd != "" && strings.HasPrefix(foldPath(dd), r) {
		return "data directory's place", true
	}
	for _, d := range s.overridesFolders(baseDir) {
		if strings.HasPrefix(d, r) {
			return "override token folder's place", true
		}
	}
	return "", false
}

// readNamesGuard reports a read operand that can read a guard file: a guard file's name, or the override tokens'.
func readNamesGuard(p string) bool {
	_, named := guardNameOf(guardBase(p))
	return named || strings.Contains(strings.ToLower(strings.ReplaceAll(p, `\`, "/")), ".opskit/override")
}
