package gitgate_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/gitgate"
)

// TestRangeScanChannelNegativeControls: for every channel a push can publish through, a
// commit that leaks it is reported on exactly that channel, the same commit is clean once
// the rule that catches it is off (the control, so the finding is not noise from another
// rule), and nothing printed carries the leaked value.
func TestRangeScanChannelNegativeControls(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a leak is reported on each push channel, with its negative control")
	}
	terms := mustParseTerms(t, secretTerm+"\n")
	pubNoTerms := gitgate.RangeOptions{PublicRepo: true}
	pubTerms := gitgate.RangeOptions{PublicRepo: true, Terms: terms}

	cases := []struct {
		name    string
		spec    commitSpec
		opts    gitgate.RangeOptions // the armed options
		control gitgate.RangeOptions // same commit, rule off: must be clean
		channel string
		scrub   string
		line    int
		file    string
		leaks   []string // values that must never be printed
		noCtrl  bool     // a universal scrub has no off switch to compare against
	}{
		{name: "author email", spec: commitSpec{Author: identity{"Test Dev", personalEmail}}, opts: pubNoTerms, control: gitgate.RangeOptions{},
			channel: gitgate.ChanAuthorEmail, scrub: "email", leaks: []string{personalEmail, "mail-corp"}},
		{name: "committer email", spec: commitSpec{Committer: identity{"Test Dev", personalEmail}}, opts: pubNoTerms, control: gitgate.RangeOptions{},
			channel: gitgate.ChanCommitterEmail, scrub: "email", leaks: []string{personalEmail}},
		{name: "author name", spec: commitSpec{Author: identity{"Zorbo Quux", "dev@example.com"}}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanAuthorName, scrub: "literal", leaks: []string{secretTerm, "Quux"}},
		{name: "committer name", spec: commitSpec{Committer: identity{"Zorbo Quux", "dev@example.com"}}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanCommitterName, scrub: "literal", leaks: []string{secretTerm, "Quux"}},
		{name: "author email term", spec: commitSpec{Author: identity{"Test Dev", termEmail}}, opts: gitgate.RangeOptions{Terms: terms}, control: gitgate.RangeOptions{},
			channel: gitgate.ChanAuthorEmail, scrub: "literal", leaks: []string{secretTerm}},
		{name: "message", spec: commitSpec{Msg: "feat: thing\n\nasked by Zorbo in chat\n"}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanMessage, scrub: "literal", line: 3, leaks: []string{secretTerm, "asked by"}},
		{name: "trailer term", spec: commitSpec{Msg: "feat: thing\n\nReviewed-by: Zorbo Quux <rq@example.com>\n"}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanMessage, scrub: "literal", line: 3, leaks: []string{secretTerm, "Quux"}},
		{name: "trailer ai attribution", spec: commitSpec{Msg: "feat: thing\n\n" + aiTrailerLine + "\n"}, opts: pubNoTerms,
			control: gitgate.RangeOptions{PublicRepo: true, AllowAIAttribution: true},
			channel: gitgate.ChanMessage, scrub: "ai-attribution", line: 3, leaks: []string{"Claude", "anthropic"}},
		{name: "trailer email", spec: commitSpec{Msg: "feat: thing\n\nSigned-off-by: Carol <" + personalEmail + ">\n"}, opts: pubNoTerms, noCtrl: true,
			channel: gitgate.ChanMessage, scrub: "email", line: 3, leaks: []string{personalEmail}},
		{name: "path", spec: commitSpec{Files: map[string]string{"notes/zorbo-todo.txt": "harmless\n"}}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanPath, scrub: "literal", leaks: []string{secretTerm, "todo", "notes"}},
		{name: "content", spec: commitSpec{Files: map[string]string{"docs/a.md": "fine\nthe owner is Zorbo today\nalso fine\n"}}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanContent, scrub: "literal", line: 2, file: "docs/a.md", leaks: []string{secretTerm, "owner is"}},
		{name: "content in path with spaces", spec: commitSpec{Files: map[string]string{"my notes/é file.txt": "x\nZorbo\n"}}, opts: pubTerms, control: pubNoTerms,
			channel: gitgate.ChanContent, scrub: "literal", line: 2, file: "my notes/é file.txt", leaks: []string{secretTerm}},
		{name: "content universal", spec: commitSpec{Files: map[string]string{"cfg.txt": "host=" + "10." + "20.30.40" + "\n"}}, opts: pubNoTerms, control: gitgate.RangeOptions{IgnorePatterns: []string{"cfg.txt"}},
			channel: gitgate.ChanContent, scrub: "private-ipv4", line: 1, file: "cfg.txt", leaks: []string{"10.20.30"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, true, "")
			if c.spec.Msg == "" {
				c.spec.Msg = "feat: change"
			}
			f.commit(c.spec)

			rep, err := f.scan(f.base+"..HEAD", c.opts)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			got := findingFor(rep, c.channel)
			if got == nil || got.Scrub != c.scrub {
				t.Fatalf("want a %s/%s finding, got: %s", c.channel, c.scrub, describe(rep))
			}
			if got.Line != c.line || got.File != c.file {
				t.Fatalf("finding position: got %s:%d want %s:%d", got.File, got.Line, c.file, c.line)
			}
			if rep.Commits != 1 {
				t.Fatalf("want 1 new commit, got %d", rep.Commits)
			}
			assertNoLeak(t, rep, nil, c.leaks...)

			if c.noCtrl {
				return
			}
			ctrl, err := f.scan(f.base+"..HEAD", c.control)
			if err != nil {
				t.Fatalf("control scan: %v", err)
			}
			if findingFor(ctrl, c.channel) != nil {
				t.Fatalf("control (rule off) must not report %s: %s", c.channel, describe(ctrl))
			}
		})
	}
}

func TestRangeScanCleanCommitsAndNoreplyIdentities(t *testing.T) {
	f := newFixture(t, true, "")
	f.setTerms(secretTerm + "\n")
	f.commit(commitSpec{
		Author: identity{"Carol Dev", noreplyEmail}, Committer: identity{"GitHub", "noreply@github.com"},
		Msg: "feat: clean change\n\nBody text.\n", Files: map[string]string{"src/main.go": "package main\n\nfunc main() {}\n"},
	})
	terms := mustParseTerms(t, secretTerm+"\n")
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true, Terms: terms})
	if err != nil || len(rep.Findings) != 0 || rep.Commits != 1 {
		t.Fatalf("clean commit must pass: %v %s", err, describe(rep))
	}
}

// Private repositories of other people keep working: the identity rule is public-only.
func TestRangeScanMetadataRuleOnlyForPublicRepos(t *testing.T) {
	f := newFixture(t, false, "")
	f.commit(commitSpec{Author: identity{"Carol", personalEmail}, Committer: identity{"Carol", personalEmail}})
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: false})
	if err != nil || len(rep.Findings) != 0 {
		t.Fatalf("private repo identity must pass: %v %s", err, describe(rep))
	}
	rep, _ = f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true})
	if len(rep.Findings) != 2 {
		t.Fatalf("public repo: author and committer email both flagged, got %s", describe(rep))
	}
}

func TestRangeScanIgnorePatternsNeverHideTermsOrCredentials(t *testing.T) {
	f := newFixture(t, false, "")
	f.commit(commitSpec{Files: map[string]string{
		"vendor/notes.txt": "addr=" + "10." + "1.2.3" + "\nowner Zorbo\n",
	}})
	terms := mustParseTerms(t, secretTerm+"\n")
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{Terms: terms, IgnorePatterns: []string{"vendor/**"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Scrub != "literal" {
		t.Fatalf("ignored path hides the IP but never a term: %s", describe(rep))
	}
}

// A merge commit is scanned for what the merge itself added; lines that came from a parent
// were scanned with that parent and are not reported twice.
func TestRangeScanMergeCommits(t *testing.T) {
	f := newFixture(t, true, "")
	terms := mustParseTerms(t, secretTerm+"\n")
	opts := gitgate.RangeOptions{PublicRepo: true, Terms: terms}

	f.git(nil, "", "-C", f.repo, "checkout", "-b", "side")
	f.commit(commitSpec{Msg: "feat: side", Files: map[string]string{"side.txt": "side line\n", "shared.txt": "base\n"}})
	f.git(nil, "", "-C", f.repo, "checkout", "main")
	f.commit(commitSpec{Msg: "feat: main", Files: map[string]string{"main.txt": "main line\n", "shared.txt": "base\n"}})
	f.git(identityEnv(placeholderID, placeholderID), "", "-C", f.repo, "merge", "--no-commit", "--no-ff", "side")
	// The merge result itself adds a line no parent has.
	f.commit(commitSpec{Msg: "merge side", Files: map[string]string{"shared.txt": "base\nowner Zorbo\n"}})

	rep, err := f.scan(f.base+"..HEAD", opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Commits != 3 {
		t.Fatalf("want side, main and merge = 3 commits, got %d", rep.Commits)
	}
	got := findingFor(rep, gitgate.ChanContent)
	if got == nil || got.File != "shared.txt" || got.Line != 2 || len(rep.Findings) != 1 {
		t.Fatalf("want the merge-introduced line reported once, got %s", describe(rep))
	}
	assertNoLeak(t, rep, nil, secretTerm)
}

func TestRangeScanBoundsFailClosed(t *testing.T) {
	f := newFixture(t, true, "")
	f.commit(commitSpec{Msg: "feat: a"})
	f.commit(commitSpec{Msg: "feat: b"})
	f.commit(commitSpec{Msg: "feat: c"})
	if _, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{MaxCommits: 2}); err == nil || !strings.Contains(err.Error(), "more than 2 new commits") {
		t.Fatalf("exceeding MaxCommits must refuse, got %v", err)
	}
	if _, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{MaxObjects: 2}); err == nil || !strings.Contains(err.Error(), "new objects") {
		t.Fatalf("exceeding MaxObjects must refuse, got %v", err)
	}
	if _, err := gitgate.ScanObjects(f.repo, []string{"--output=x"}, nil, gitgate.RangeOptions{}); err == nil {
		t.Fatal("an option-looking revision must be rejected")
	}
	if _, err := f.scan("no-such-ref..HEAD", gitgate.RangeOptions{}); err == nil {
		t.Fatal("an unresolvable range must fail closed, not pass")
	}
	if _, err := gitgate.ScanObjects(f.repo, nil, nil, gitgate.RangeOptions{}); err == nil {
		t.Fatal("no revision must be an error")
	}
	if _, _, err := gitgate.ParseRange("a...b"); err == nil {
		t.Fatal("symmetric ranges are not supported")
	}
	// MaxFindings stops the scan and says so; the push is still refused.
	for i := 0; i < 5; i++ {
		f.commit(commitSpec{Msg: fmt.Sprintf("feat: %d", i), Author: identity{"C", personalEmail}})
	}
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true, MaxFindings: 3})
	if err != nil || len(rep.Findings) != 3 || !rep.Truncated {
		t.Fatalf("want 3 findings and Truncated, got err=%v %s truncated=%v", err, describe(rep), rep.Truncated)
	}
}

// A blob over the 5 MiB gate limit is a finding, never a silent skip.
func TestRangeScanOversizedObjectIsAFinding(t *testing.T) {
	f := newFixture(t, true, "")
	big := strings.Repeat("x", gitgate.MaxStagedBlobBytes+1)
	f.commit(commitSpec{Files: map[string]string{"big/blob.txt": big + "\nowner Zorbo\n"}})
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true, Terms: mustParseTerms(t, secretTerm+"\n")})
	got := findingFor(rep, gitgate.ChanObject)
	if err != nil || got == nil || got.Scrub != "oversized-object" || got.File != "big/blob.txt" {
		t.Fatalf("an oversized blob must be reported, got err=%v %s", err, describe(rep))
	}
}

// TestRangeScanTwoThousandCommitsIsBounded: the scan is one streaming git process, so a
// large range finishes in seconds. The ceiling is generous for slow CI runners; the scan's
// own deadline (DefaultRangeTimeout) is the hard limit.
func TestRangeScanTwoThousandCommitsIsBounded(t *testing.T) {
	const n = 2000
	f := newFixture(t, true, "")
	var b strings.Builder
	parent := f.base
	for i := 0; i < n; i++ {
		msg := fmt.Sprintf("chore: step %d", i)
		content := fmt.Sprintf("line %d\nsecond line %d\n", i, i)
		fmt.Fprintf(&b, "commit refs/heads/bulk\nauthor Test Dev <dev@example.com> %d +0000\ncommitter Test Dev <dev@example.com> %d +0000\ndata %d\n%s\n", 1700000000+i, 1700000000+i, len(msg), msg)
		if i == 0 {
			fmt.Fprintf(&b, "from %s\n", parent)
		}
		fmt.Fprintf(&b, "M 100644 inline dir%d/file.txt\ndata %d\n%s\n", i%20, len(content), content)
	}
	f.git(nil, b.String(), "-C", f.repo, "fast-import", "--quiet")

	start := time.Now()
	rep, err := f.scan(f.base+"..bulk", gitgate.RangeOptions{PublicRepo: true, Terms: mustParseTerms(t, secretTerm+"\n")})
	elapsed := time.Since(start)
	if err != nil || rep.Commits != n || len(rep.Findings) != 0 {
		t.Fatalf("2000-commit range: err=%v %s", err, describe(rep))
	}
	const ceiling = 60 * time.Second
	t.Logf("scanned %d commits in %s (ceiling %s)", n, elapsed, ceiling)
	if elapsed > ceiling {
		t.Fatalf("scan took %s, over the %s ceiling", elapsed, ceiling)
	}

	// A single bad commit deep in the range is still found.
	f.git(nil, "", "-C", f.repo, "checkout", "-q", "bulk")
	f.commit(commitSpec{Msg: "feat: last", Files: map[string]string{"z.txt": "owner Zorbo\n"}})
	rep, err = f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true, Terms: mustParseTerms(t, secretTerm+"\n")})
	if err != nil || rep.Commits != n+1 || findingFor(rep, gitgate.ChanContent) == nil {
		t.Fatalf("bad commit in a large range: err=%v %s", err, describe(rep))
	}
}

func TestScanTextPRBody(t *testing.T) {
	terms := mustParseTerms(t, secretTerm+"\n")
	opts := gitgate.RangeOptions{PublicRepo: true, Terms: terms}
	clean := []byte("Add the gate\n\nNo personal data here.\n\n" + "\U0001F916 Gener" + "ated with [Claude Code](https://claude.com/claude-code)\n")
	if got := gitgate.ScanText(clean, opts); len(got) != 0 {
		t.Fatalf("clean PR text (platform attribution footer included) must pass: %+v", got)
	}
	bad := []byte("Title line\n\nThis was requested by Zorbo.\nSee " + "/ho" + "me/carol/src and " + personalEmail + "\n")
	got := gitgate.ScanText(bad, opts)
	scrubs := map[string]bool{}
	for _, f := range got {
		scrubs[f.Scrub] = true
		if f.Channel != gitgate.ChanText || f.Line < 3 {
			t.Fatalf("finding position: %+v", f)
		}
	}
	for _, want := range []string{"literal", "home-path", "email"} {
		if !scrubs[want] {
			t.Fatalf("PR text negative control: want %s finding, got %+v", want, got)
		}
	}
	rep := gitgate.RangeReport{Findings: got}
	assertNoLeak(t, rep, nil, secretTerm, "carol", "mail-corp")
	if got := gitgate.ScanText(bad, gitgate.RangeOptions{PublicRepo: true}); len(got) != 2 {
		t.Fatalf("without terms only the universal scrubs fire: %+v", got)
	}
	if got := gitgate.ScanText([]byte("a\x00b"), opts); len(got) != 1 || got[0].Scrub != "binary" {
		t.Fatalf("NUL bytes must be refused, not skipped: %+v", got)
	}
}
