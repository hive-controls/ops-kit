package syncer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness"
)

// refusalKind is why a file counts as published.
type refusalKind int

const (
	kindNone        refusalKind = iota
	kindNoRepo                  // no .git at or above the folder yet
	kindGitRefused              // git exited non-zero listing the index
	kindGitSilent               // git did not answer (the index or the ignore rules)
	kindTracked                 // git's index holds the file
	kindLink                    // a link or redirect between the root and the file
	kindPathRefused             // the path check refused the folder's own path (such as a $ in it)
	kindNameRefused             // the path check or the file system refused a name on the way
	kindUnreadable              // a folder on the way could not be read or written (rule: the folder)
	kindOtherRepo               // a submodule or nested repository holds the file
	kindCaseTwin                // a part is on disk in another letter case (rule: stored, part)
	kindNameClash               // a part is, to the file system, a part another row writes (rule: stored, part)
	kindDiskName                // the file system keeps a part under another name (rule: part[, stored])
	kindNameForm                // the name written differs from the name judged, or is not NFC
	kindCommitted               // projection: committed: opskit keeps nothing out of git
	kindNotTop                  // the folder is not the top of its repository
	kindNegated                 // a negation decides: git would not ignore the file
	kindNotIgnored              // git reports no rule keeping the file out
)

// refusalRole is what the refused file is to the row: the target itself (repo or machine scope), or
// a side file that records or copies what the row writes.
type refusalRole int

const (
	roleTarget refusalRole = iota
	roleMachine
	roleRepoLock
	roleMachineLock
	roleBackups
	roleTemp
)

// refusalCause is what a refuse_private row was refused for, kept so that refusals sharing one
// cause are reported as one (RefusalLines). subject is the target as the text names it. also: the
// row's other causes, found in the same check.
type refusalCause struct {
	kind    refusalKind
	rule    string
	role    refusalRole
	via     string // the side file's name in the text, when the refusal is through one
	viaRole refusalRole
	subject string
	link    string // the machine file's own name, when it is a symbolic link into the repository
	earlier earlier
	sources []string
	also    []*refusalCause
}

// earlier is what an earlier sync left at a refused row's file, as this sync's plan read it.
type earlier int

const (
	earlierNone    earlier = iota
	earlierFile            // the file an earlier sync wrote is on disk
	earlierEntries         // the entries an earlier sync wrote into a shared file are on disk
)

// machineMCPs names the MCP servers of profile.yaml as a private source.
const machineMCPs = "the MCP servers of this machine"

// linkFix is the fix of a machine file that is a symbolic link into the public repository: what
// git would do with the file the link leads to is not the person's question; the link is. The
// other way out names where each private source is kept.
func linkFix(n int, sources []string) string {
	link := "replace the link with a plain file"
	if n > 1 {
		link = "replace each link with a plain file"
	}
	ways := []string{link}
	for _, s := range sources {
		switch s {
		case machineMCPs:
			ways = append(ways, "remove those MCP servers from the mcps: section of profile.yaml in opskit's config folder")
		case originLabel(harness.OriginOverlay):
			ways = append(ways, "remove those skills, rules or agents from the overlay")
		case originLabel(harness.OriginConfigPack):
			ways = append(ways, "remove that pack from opskit's config folder")
		default:
			ways = append(ways, "remove that text from "+s)
		}
	}
	return strings.Join(ways, ", or ") + "; then run `opskit sync`."
}

const publicRepoNote = "in this public repository (public_repo: true)"

var gitSilentFix = "check that git is installed and works in this folder, then run `opskit sync` again."

// refusalText says, for one kind, why the file counts as published and how to fix it. Each takes
// the file as the text names it, the kind's detail (a rule's location, a stored name) and whether
// the file is a machine file. lockFix, when set, is the fix when the file is .opskit/kit.lock.
type refusalText struct {
	why     func(k, rule string, machine bool) string
	fix     func(k, rule string, machine bool) string
	lockFix string
}

// orPreserve offers preserve_paths, which only repo-scope targets honor.
func orPreserve(k string, machine bool) string {
	if machine {
		return ""
	}
	return ", or add " + k + " to preserve_paths in .opskit.yaml"
}

// splitRule reads a detail of two names (part and stored name) kept in one rule string.
func splitRule(rule string) (string, string) {
	a, b, _ := strings.Cut(rule, "\x00")
	return a, b
}

// refusalTexts is the one table from kind to reason and fix. Every text reads with one file or a
// list of files as k.
var refusalTexts = map[refusalKind]refusalText{
	kindNoRepo: {
		why: func(k, _ string, _ bool) string {
			return "this folder is marked public (public_repo: true) but is not a git repository yet, so opskit cannot keep " + k + " out of git once it starts"
		},
		fix: func(string, string, bool) string {
			return "start the repository with `git init`, then run `opskit sync`."
		},
	},
	kindGitRefused: {
		why: func(k, _ string, _ bool) string {
			return "git refused this folder, so opskit cannot tell whether git tracks " + k + " " + publicRepoNote + ", and that counts as tracked"
		},
		fix: func(string, string, bool) string {
			return "run `git status` in this folder. If git calls the folder unsafe, run `git config --global --add safe.directory <this folder>`; then run `opskit sync` again."
		},
	},
	kindGitSilent: {
		why: func(k, _ string, _ bool) string {
			return "git did not answer about " + k + " " + publicRepoNote + ", and that counts as published"
		},
		fix: func(string, string, bool) string { return gitSilentFix },
	},
	kindTracked: {
		why: func(k, _ string, _ bool) string { return "git tracks " + k + " " + publicRepoNote },
		fix: func(k, _ string, machine bool) string {
			if machine {
				return "stop tracking it with `git rm --cached " + k + "`, make git ignore it (for example with a line for it in .git/info/exclude), then run `opskit sync`."
			}
			return trackedFix(k)
		},
		lockFix: "stop tracking it: run `git rm --cached " + repoKitLockEntry + "`, then `opskit sync`; opskit then keeps it out of git.",
	},
	kindLink: {
		why: func(k, _ string, _ bool) string {
			return "the way to " + k + " " + publicRepoNote + " passes through a link or a redirect (a symbolic link or a junction), so git could publish the file it leads to"
		},
		fix: func(k, _ string, machine bool) string {
			return "make each folder on the way to " + k + " a plain folder instead of a link" + orPreserve(k, machine) + "; then run `opskit sync`."
		},
		lockFix: "make .opskit a plain folder instead of a link, then run `opskit sync`.",
	},
	kindPathRefused: {
		why: func(k, _ string, _ bool) string {
			return "opskit's path check refused the path to " + k + " " + publicRepoNote +
				": the folder's own path holds what it does not accept ($ or a %NAME% sequence, which read as an unexpanded variable, or a device prefix), so opskit cannot tell which file git would see"
		},
		fix: func(string, string, bool) string {
			return "reach the folder (the repository, or for a machine file the home folder) through a path with no $, %NAME% sequence or device prefix; then run `opskit sync`."
		},
	},
	kindNameRefused: {
		why: func(k, _ string, _ bool) string {
			return "opskit's path check or the file system refused a name on the way to " + k + " " + publicRepoNote +
				" (for example a character opskit does not accept in a path, such as $, or a name the system cannot create), so opskit cannot tell which file git would see"
		},
		fix: func(k, _ string, machine bool) string {
			return "rename the skill or agent so its name holds only letters, digits, dots, dashes and underscores" + orPreserve(k, machine) + "; then run `opskit sync`."
		},
	},
	kindUnreadable: {
		why: func(k, rule string, _ bool) string {
			return "opskit could not read or create entries in " + folderName(rule) + " on the way to " + k + " " + publicRepoNote + ", so it cannot tell which file git would see"
		},
		fix: func(_, rule string, _ bool) string {
			return "check that " + folderName(rule) + " can be read and written (its permissions); then run `opskit sync`."
		},
	},
	kindNameClash: {
		why: func(k, rule string, _ bool) string {
			stored, part := splitRule(rule)
			return fmt.Sprintf("the file system treats %q, on the way to %s %s, as %q, which this sync also writes, so git would see the file under that name, which opskit's entry does not name",
				part, k, publicRepoNote, stored)
		},
		fix: func(string, string, bool) string {
			return "two names this sync writes are one name to the file system (they differ only in letter case, or by a trailing dot or space): rename one of them (a skill's or agent's name: line, or a file or folder in a skill); then run `opskit sync`."
		},
	},
	kindOtherRepo: {
		why: func(k, _ string, _ bool) string {
			return "another git repository (a submodule or a nested repository) holds " + k + " " + publicRepoNote + ", and opskit does not manage its ignore rules"
		},
		fix: func(k, _ string, machine bool) string {
			if machine {
				return "make git ignore " + k + " in the repository that holds it, then run `opskit sync`."
			}
			return "add " + k + " to preserve_paths in .opskit.yaml; opskit then does not write there. To manage that repository, enroll it on its own."
		},
	},
	kindCaseTwin: {
		why: func(k, rule string, _ bool) string {
			stored, part := splitRule(rule)
			return fmt.Sprintf("%q is already on disk where opskit would write %q on the way to %s %s, and the file system treats the two names as one, so git would see the file under the other name, which opskit's entry does not name",
				stored, part, k, publicRepoNote)
		},
		fix: func(_, rule string, _ bool) string {
			stored, part := splitRule(rule)
			return fmt.Sprintf("rename %q to %q (only the letter case changes), or rename the skill or agent; then run `opskit sync`.", stored, part)
		},
	},
	kindDiskName: {
		why: func(k, rule string, _ bool) string {
			part, stored := splitRule(rule)
			how := "under another name (a short name with ~, a dropped trailing dot or space, or another Unicode form)"
			if stored != "" {
				how = fmt.Sprintf("under another name (%q)", stored)
			}
			return fmt.Sprintf("the file system stores %q, on the way to %s %s, %s, so git would see a file opskit's entry does not name", part, k, publicRepoNote, how)
		},
		fix: func(k, _ string, machine bool) string {
			return "the system stores that name differently: rename the skill or agent (its name: line) to a name it keeps as written, for example without a trailing dot or a ~ short name" + orPreserve(k, machine) + "; then run `opskit sync`."
		},
	},
	kindNameForm: {
		why: func(k, _ string, _ bool) string {
			return "the name opskit would write for " + k + " " + publicRepoNote + " is not exactly the name git is asked about: it has a leading or trailing space, or it is not in composed Unicode form (NFC), which git on macOS reads in another form"
		},
		fix: func(k, _ string, machine bool) string {
			return "rename the skill or agent so its name has no leading or trailing space and uses composed characters (NFC)" + orPreserve(k, machine) + "; then run `opskit sync`."
		},
	},
	kindCommitted: {
		why: func(k, _ string, _ bool) string {
			return "projection: committed tells opskit not to keep " + k + " out of git " + publicRepoNote
		},
		fix: func(k, _ string, _ bool) string {
			return "set projection: local in .opskit.yaml for this repository, or add " + k + " to preserve_paths there; opskit then keeps its files out of git."
		},
	},
	kindNotTop: {
		why: func(k, _ string, _ bool) string {
			return "this folder is not the top of its git repository, so opskit cannot keep " + k + " out of git " + publicRepoNote
		},
		fix: func(k, _ string, _ bool) string {
			return "enroll the top folder of the repository (the one that holds .git) instead of this subfolder, or add " + k + " to preserve_paths in .opskit.yaml."
		},
	},
	kindNegated: {
		why: func(k, rule string, machine bool) string {
			if machine {
				return "a rule at " + rule + " tells git not to ignore " + k + " " + publicRepoNote
			}
			return "a rule at " + rule + " tells git not to ignore " + k + " " + publicRepoNote + ", and it wins over opskit's entry in .git/info/exclude"
		},
		fix: func(k, rule string, machine bool) string {
			return "remove or narrow that rule (" + rule + ")" + orPreserve(k, machine) + "; then run `opskit sync`."
		},
		lockFix: "remove or narrow that rule, then run `opskit sync`.",
	},
	kindNotIgnored: {
		why: func(k, _ string, machine bool) string {
			if machine {
				return "git does not report " + k + " as ignored " + publicRepoNote + ", and opskit's entry in .git/info/exclude lists only the files opskit writes for this repository itself, so it counts as published"
			}
			return "git does not report " + k + " as ignored " + publicRepoNote + ", even with opskit's entry in .git/info/exclude, so it counts as published"
		},
		fix: func(k, _ string, machine bool) string {
			if machine {
				return "make git ignore " + k + ": add a line for it to .git/info/exclude or to your global git ignore file, then run `opskit sync`."
			}
			return "add " + k + " to preserve_paths in .opskit.yaml; opskit then does not write there."
		},
		lockFix: "run `git check-ignore -v " + repoKitLockEntry + "` to see which rule git applies, then run `opskit sync`.",
	},
}

// explain is the reason and fix for one kind about k, as the file it is to the row (role).
func explain(kind refusalKind, k, rule string, role refusalRole) (why, fix string) {
	t := refusalTexts[kind]
	machine := role != roleTarget && role != roleRepoLock
	why = t.why(k, rule, machine)
	switch role {
	case roleRepoLock:
		if fix = t.fix(k, rule, false); t.lockFix != "" {
			fix = t.lockFix
		}
	case roleMachineLock, roleBackups:
		fix = dataFix(kind, k, rule, role)
	case roleTemp:
		if why, fix = t.why(k, rule, false), t.fix(k, rule, true); kind == kindNotIgnored {
			why = "git does not report " + k + " as ignored " + publicRepoNote
			fix = "make git ignore them: add the line .opskit-tmp-* to .git/info/exclude or to your global git ignore file, then run `opskit sync`."
		}
	default:
		fix = t.fix(k, rule, machine)
	}
	return why, fix
}

// folderName names a folder of the repository by its slash path ("" is the top folder).
func folderName(rel string) string {
	if rel == "" {
		return "the repository's top folder"
	}
	return rel + "/"
}

// dataFix is the fix for a file of opskit's data folder that lies inside the public repository. The
// backups folder must be ignored as the folder itself: opskit asks git about the folder, not about
// each copy it may later write there.
func dataFix(kind refusalKind, k, rule string, role refusalRole) string {
	const away = "or set OPSKIT_DATA_DIR to a folder outside this repository; then run `opskit sync`."
	switch kind {
	case kindNegated:
		return "remove or narrow that rule (" + rule + "), " + away
	case kindTracked:
		return "stop tracking it with `git rm --cached " + k + "` and make git ignore it, " + away
	}
	if role == roleBackups {
		return "make git ignore the folder " + k + " itself (for example with the line /" + k + " in .git/info/exclude; opskit needs the folder itself ignored, not only the files in it), " + away
	}
	return "make git ignore " + k + " (for example with a line for it in .git/info/exclude), " + away
}

// trackedFix is the one-step way past a refusal of a file git tracks: keep opskit's text out of
// it. For AGENTS.md the rules then go to each harness's untracked local file.
func trackedFix(key string) string {
	if strings.EqualFold(key, "AGENTS.md") {
		return "add AGENTS.md to preserve_paths in .opskit.yaml, or set projection: local for this repository; opskit then writes the rules to untracked local files instead."
	}
	return fmt.Sprintf("add %s to preserve_paths in .opskit.yaml; opskit then does not write there.", key)
}

// cause is the reason and fix of c alone about subject (one file, or a list of n files) whose text
// comes from sources.
func (c *refusalCause) cause(subject string, n int, sources []string) (why, fix string) {
	if c.via == "" {
		if why, fix = explain(c.kind, subject, c.rule, c.role); c.link != "" {
			fix = linkFix(n, sources)
		}
		return why, fix
	}
	why, fix = explain(c.kind, c.via, c.rule, c.viaRole)
	what := "its name"
	if n > 1 {
		what = "their names"
	}
	switch c.viaRole {
	case roleBackups:
		why += ", and opskit keeps earlier copies of " + subject + " there, so their text would be published"
	case roleTemp:
		where := "beside it"
		if n > 1 {
			where = "beside them"
		}
		why += ", and an interrupted write can leave the text opskit writes to " + subject + " in such a file " + where
	default:
		why += ", and opskit would record " + subject + " there, so " + what + " would be published"
	}
	return why, fix
}

// text is the reason and fix of c and of its other causes about subject (one file, or a list of n
// files): every cause, so that one round of fixes clears the row.
func (c *refusalCause) text(subject string, n int, sources []string) (reason, fix string) {
	why, fix := c.cause(subject, n, sources)
	negated := map[string]bool{}
	if c.kind == kindNegated {
		negated[c.rule] = true
	}
	for _, a := range c.also {
		w, f := a.cause(subject, n, sources)
		why += "; also, " + w
		// One rule that tells git not to ignore both files is fixed by one step: name it once.
		if a.kind == kindNegated && negated[a.rule] {
			continue
		}
		if a.kind == kindNegated {
			negated[a.rule] = true
		}
		fix += " Also: " + f
	}
	switch {
	case c.link != "" && n > 1:
		why += "; these are machine files of this machine, symbolic links into the public repository"
	case c.link != "":
		why += "; " + c.link + " on this machine is a symbolic link to " + subject
	case c.role == roleMachine:
		what := subject + " is a machine file"
		if n > 1 {
			what = "these are machine files"
		}
		why += " (" + what + ", and this machine's harness folders lie inside the public repository)"
	}
	done, first := c.left(subject, n)
	fix = first + fix
	return fmt.Sprintf("refused: %s. The content would include text from %s; writing it would publish that text, so %s. Fix: %s",
		why, strings.Join(sources, ", "), done, fix), fix
}

// left says what this sync did and what an earlier sync left on disk for subject (one file, or a
// list of n files), and the fix's first step when that is now published: "nothing was written" is
// true of this sync only, and a person reads it as safe.
func (c *refusalCause) left(subject string, n int) (done, first string) {
	is, it, these := "is", "it", subject
	if n > 1 {
		is, it, these = "are", "them", "these files"
	}
	if c.earlier == earlierNone {
		return "nothing was written", ""
	}
	if c.via != "" {
		// The row's own file passed its check; the refusal is about a side file.
		if c.earlier == earlierEntries {
			return "this sync wrote nothing for " + it + "; the entries an earlier sync wrote into " + subject + " are still on disk", ""
		}
		return "this sync wrote nothing for " + it + "; " + subject + ", which an earlier sync wrote, " + is + " still on disk", ""
	}
	// The reason above is about the file itself: for these kinds git would show it to `git add`.
	certain := c.kind == kindTracked || c.kind == kindNegated || c.kind == kindNotIgnored
	if c.earlier == earlierEntries {
		how := "they count as published now, for the same reason"
		if certain {
			how = "git would publish them now"
		}
		return "this sync did not write it. But the entries an earlier sync wrote into " + subject + " are still there, and " + how,
			"remove opskit's entries from " + these + " now, or "
	}
	how := it + " counts as published now, for the same reason"
	if n > 1 {
		how = "they count as published now, for the same reason"
	}
	if certain {
		how = "git would publish " + it + " now"
	}
	return "this sync did not write it. But " + subject + ", which an earlier sync wrote, " + is + " still there, and " + how,
		"delete " + these + " now, or "
}

func refusalItem(p pendingTarget, kind refusalKind, rule string, via *sideFile) PlanItem {
	c := &refusalCause{kind: kind, rule: rule, role: roleTarget, subject: p.lockKey, sources: p.sources}
	if p.machine {
		c.role, c.subject = roleMachine, p.name
	}
	if p.linked {
		c.link = p.lockKey
	}
	c.earlier = p.earlier
	if via != nil {
		c.via, c.viaRole = via.label(), via.role
	}
	reason, fix := c.text(c.subject, 1, c.sources)
	return PlanItem{
		Action:  ActionRefusePrivate,
		Scope:   p.ch.Scope,
		LockKey: p.ch.LockKey,
		Path:    p.ch.Path,
		Reason:  reason,
		Fix:     fix,
		Change:  p.ch,
		refusal: c,
	}
}

// joinRefusals is one row's refusal that names every cause found for it in one check (items: the
// row's refusal for each cause, its own first).
func joinRefusals(items []PlanItem) PlanItem {
	it := items[0]
	if len(items) == 1 {
		return it
	}
	c := *it.refusal
	for _, o := range items[1:] {
		c.also = append(c.also, o.refusal)
	}
	it.refusal = &c
	it.Reason, it.Fix = c.text(c.subject, 1, c.sources)
	return it
}

// label is the side file as a refusal names it: a folder by its path, a temporary file's name by
// what it stands for, without its folder (the text says they lie beside the refused files), so the
// rows of every folder that share one rule are one refusal.
func (s sideFile) label() string {
	switch s.role {
	case roleBackups:
		return s.name + "/"
	case roleTemp:
		return "opskit's temporary files"
	}
	return s.name
}

// refusalGroup is one reported refusal: the rows that share one cause.
type refusalGroup struct {
	keys, subjects []string
	cause          *refusalCause
	sources        map[string]bool
	reason         string // the row's own reason, for a group of one
	fix            string
}

// refusalGroups gathers the refuse_private rows of items by cause (kind, detail, role and side
// file), in plan order: one deciding rule that refuses four copies of a skill is one message.
func refusalGroups(items []PlanItem) []*refusalGroup {
	var out []*refusalGroup
	byCause := map[string]*refusalGroup{}
	for _, it := range items {
		if it.Action != ActionRefusePrivate {
			continue
		}
		c := it.refusal
		var g *refusalGroup
		if c != nil {
			id := ""
			for _, x := range append([]*refusalCause{c}, c.also...) {
				id += fmt.Sprintf("%d\x00%s\x00%d\x00%s\x00%d\x00%t\x00%d\x01", x.kind, x.rule, x.role, x.via, x.viaRole, x.link != "", x.earlier)
			}
			g = byCause[id]
			if g == nil {
				g = &refusalGroup{cause: c, sources: map[string]bool{}}
				byCause[id] = g
				out = append(out, g)
			}
			g.subjects = append(g.subjects, c.subject)
			for _, s := range c.sources {
				g.sources[s] = true
			}
		} else {
			g = &refusalGroup{}
			out = append(out, g)
		}
		g.keys = append(g.keys, it.LockKey)
		if len(g.keys) == 1 {
			g.reason, g.fix = it.Reason, it.Fix
		}
	}
	for _, g := range out {
		if len(g.keys) > 1 {
			src := make([]string, 0, len(g.sources))
			for s := range g.sources {
				src = append(src, s)
			}
			sort.Strings(src)
			g.reason, g.fix = g.cause.text(listOf(g.subjects), len(g.subjects), src)
		}
	}
	return out
}

func listOf(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// RefusalLines formats the refuse_private rows of items as "lock_key: reason", in plan order:
// the one way every command that syncs reports a refusal. Rows that share one cause are one line,
// "key, key: reason", with one fix.
func RefusalLines(items []PlanItem) []string {
	var out []string
	for _, g := range refusalGroups(items) {
		out = append(out, strings.Join(g.keys, ", ")+": "+g.reason)
	}
	return out
}

// RefusalFix is the fix of the first reported refusal of items, or "".
func RefusalFix(items []PlanItem) string {
	if gs := refusalGroups(items); len(gs) > 0 {
		return gs[0].fix
	}
	return ""
}
