package syncer

import (
	"strings"
	"testing"
)

// TestRefusalSaysWhatIsOnDisk: a refusal says "nothing was written" only when no earlier sync left
// the file; otherwise it says what is still there, whether git would publish it now (only where the
// reason itself says git shows the file), and starts the fix with removing it. A refusal through a
// side file says the row's file is still on disk, with no claim about it. One rule that decides
// for two files is named once in the fix. Relies on no file system behavior.
func TestRefusalSaysWhatIsOnDisk(t *testing.T) {
	const k, src = ".claude/skills/s/SKILL.md", "the overlay"
	temp := func(rule string) *refusalCause {
		return &refusalCause{kind: kindNegated, rule: rule, role: roleTarget, via: "opskit's temporary files", viaRole: roleTemp}
	}
	for _, tc := range []struct {
		name      string
		c         refusalCause
		subject   string
		n         int
		want, not []string
	}{
		{"never-written", refusalCause{kind: kindNegated, rule: "line 1 of .gitignore"}, k, 1,
			[]string{"so nothing was written. Fix: remove or narrow that rule"}, []string{"earlier sync"}},
		{"file-negated", refusalCause{kind: kindNegated, rule: "line 1 of .gitignore", earlier: earlierFile}, k, 1,
			[]string{"so this sync did not write it. But " + k + ", which an earlier sync wrote, is still there, and git would publish it now. Fix: delete " + k + " now, or remove or narrow that rule"},
			[]string{"nothing was written"}},
		{"files-tracked", refusalCause{kind: kindTracked, earlier: earlierFile}, "a and b", 2,
			[]string{"But a and b, which an earlier sync wrote, are still there, and git would publish them now. Fix: delete these files now, or "}, nil},
		{"entries-not-ignored", refusalCause{kind: kindNotIgnored, earlier: earlierEntries}, ".mcp.json", 1,
			[]string{"But the entries an earlier sync wrote into .mcp.json are still there, and git would publish them now. Fix: remove opskit's entries from .mcp.json now, or "}, nil},
		{"file-git-silent", refusalCause{kind: kindGitSilent, earlier: earlierFile}, k, 1,
			[]string{"is still there, and it counts as published now, for the same reason. Fix: delete " + k + " now, or "},
			[]string{"git would publish"}},
		{"through-the-kit-lock", refusalCause{kind: kindNotIgnored, via: repoKitLockEntry, viaRole: roleRepoLock, earlier: earlierFile}, k, 1,
			[]string{"so this sync wrote nothing for it; " + k + ", which an earlier sync wrote, is still on disk. Fix: run `git check-ignore"},
			[]string{"git would publish", "delete "}},
		{"one-rule-named-once", refusalCause{kind: kindNegated, rule: "line 1 of .gitignore", also: []*refusalCause{temp("line 1 of .gitignore")}}, k, 1,
			[]string{"; also, a rule at line 1 of .gitignore"}, []string{"Also: "}},
		{"two-rules-named-each", refusalCause{kind: kindNegated, rule: "line 1 of .gitignore", also: []*refusalCause{temp("line 2 of .gitignore")}}, k, 1,
			[]string{"Also: remove or narrow that rule (line 2 of .gitignore)"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, fix := tc.c.text(tc.subject, tc.n, []string{src})
			for _, w := range tc.want {
				if !strings.Contains(reason, w) {
					t.Errorf("missing %q in:\n%s", w, reason)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(reason, w) {
					t.Errorf("unexpected %q in:\n%s", w, reason)
				}
			}
			if !strings.HasSuffix(reason, "Fix: "+fix) {
				t.Errorf("the fix returned is not the fix the reason ends with: %q", fix)
			}
		})
	}
}

// TestRefusalGroupsApartByWhatIsOnDisk: two rows refused for one rule, one of them left on disk by an
// earlier sync, are two messages: one text would say of both what is true of one. Relies on no file
// system behavior.
func TestRefusalGroupsApartByWhatIsOnDisk(t *testing.T) {
	item := func(key string, e earlier) PlanItem {
		c := &refusalCause{kind: kindNegated, rule: "line 1 of .gitignore", subject: key, sources: []string{"the overlay"}, earlier: e}
		reason, fix := c.text(key, 1, c.sources)
		return PlanItem{Action: ActionRefusePrivate, LockKey: key, Reason: reason, Fix: fix, refusal: c}
	}
	lines := RefusalLines([]PlanItem{item("a/SKILL.md", earlierFile), item("b/SKILL.md", earlierNone)})
	if len(lines) != 2 || !strings.Contains(lines[0], "which an earlier sync wrote") || !strings.Contains(lines[1], "nothing was written") {
		t.Fatalf("want two lines, the first about the file on disk:\n%s", strings.Join(lines, "\n"))
	}
}
