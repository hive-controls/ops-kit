package gitgate_test

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func termOpts(t *testing.T) gitgate.RangeOptions {
	return gitgate.RangeOptions{PublicRepo: true, Terms: mustParseTerms(t, secretTerm+"\n")}
}

func utf16Bytes(s string, order binary.AppendByteOrder, bom bool) string {
	units := utf16.Encode([]rune(s))
	var out []byte
	if bom {
		units = append([]uint16{0xFEFF}, units...)
	}
	for _, u := range units {
		out = order.AppendUint16(out, u)
	}
	return string(out)
}

// Each test below reproduces something the old `git log -p` reading did not see. The
// scan reads the objects, so none of them can hide a term any more.

func TestScanSeesFilesGitCallsBinary(t *testing.T) {
	f := newFixture(t, true, "")
	f.commit(commitSpec{Msg: "feat: attrs", Files: map[string]string{
		".gitattributes": "*.dat binary\n*.log -diff\n*.txt -text -diff\n",
		"a.dat":          "plain\nowner Zorbo\n",
		"b.log":          "owner Zorbo\n",
		"c.txt":          "owner Zorbo again\n",
	}})
	rep, err := f.scan(f.base+"..HEAD", termOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	for _, fd := range rep.Findings {
		if fd.Channel == gitgate.ChanContent && fd.Scrub == "literal" {
			hits++
		}
	}
	if hits != 3 {
		t.Fatalf("binary/-diff attributes must not hide content: want 3 content hits, got %s", describe(rep))
	}
	assertNoLeak(t, rep, nil, secretTerm)
}

func TestScanSeesUTF16AndNulBlobs(t *testing.T) {
	f := newFixture(t, true, "")
	f.commit(commitSpec{Msg: "feat: wide", Files: map[string]string{
		"le.txt":    utf16Bytes("the owner is Zorbo\r\n", binary.LittleEndian, true),
		"be.txt":    utf16Bytes("the owner is Zorbo\n", binary.BigEndian, false),
		"wide0.bin": "head\x00tail owner Zorbo\x00",
		"clean.bin": "head\x00tail nothing here\x00",
		"clean16":   utf16Bytes("nothing to see\n", binary.LittleEndian, true),
	}})
	rep, err := f.scan(f.base+"..HEAD", termOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, fd := range rep.Findings {
		if fd.Channel != gitgate.ChanContent || fd.Scrub != "literal" || fd.Line != 0 {
			t.Fatalf("unexpected finding %s", fd)
		}
		files[fd.File] = true
	}
	for _, want := range []string{"le.txt", "be.txt", "wide0.bin"} {
		if !files[want] {
			t.Fatalf("%s must be reported (raw or UTF-16 reading), got %s", want, describe(rep))
		}
	}
	if files["clean.bin"] || files["clean16"] || len(files) != 3 {
		t.Fatalf("control: files without the term stay clean: %s", describe(rep))
	}
	// A NUL byte switches off the universal scrubs for that file: terms only.
	g := newFixture(t, true, "")
	g.commit(commitSpec{Files: map[string]string{"ip.bin": "host=" + "10." + "1.2.3" + "\x00"}})
	rep, _ = g.scan(g.base+"..HEAD", termOpts(t))
	if len(rep.Findings) != 0 {
		t.Fatalf("NUL blobs get private terms only: %s", describe(rep))
	}
}

// The first commit of a repository is how this repository will be published.
func TestScanSeesRootCommitDespiteShowRootOff(t *testing.T) {
	f := newFixture(t, true, "")
	f.git(nil, "", "-C", f.repo, "config", "log.showRoot", "false")
	f.git(nil, "", "-C", f.repo, "checkout", "-q", "--orphan", "fresh")
	f.git(nil, "", "-C", f.repo, "rm", "-rfq", ".")
	root := f.commit(commitSpec{Msg: "root", Author: identity{"Zorbo Quux", personalEmail}, Files: map[string]string{"only.txt": "owner Zorbo\n"}})
	tips, known, _ := gitgate.ParseRange(root)
	rep, err := gitgate.ScanRefs(f.repo, nil, tips, known, termOpts(t))
	if err != nil || rep.Commits != 1 {
		t.Fatalf("scan: %v %s", err, describe(rep))
	}
	for _, ch := range []string{gitgate.ChanAuthorName, gitgate.ChanAuthorEmail, gitgate.ChanContent} {
		if findingFor(rep, ch) == nil {
			t.Fatalf("root commit: want a %s finding, got %s", ch, describe(rep))
		}
	}
}

func TestScanIgnoresReplaceRefs(t *testing.T) {
	f := newFixture(t, true, "")
	bad := f.commit(commitSpec{Msg: "feat: bad", Files: map[string]string{"x.txt": "owner Zorbo\n"}})
	tip := f.commit(commitSpec{Msg: "feat: clean on top", Files: map[string]string{"y.txt": "fine\n"}})
	f.git(nil, "", "-C", f.repo, "replace", bad, f.base) // history now *shows* the clean base in place of bad
	rep, err := gitgate.ScanRefs(f.repo, nil, []string{tip}, []string{f.base}, termOpts(t))
	if err != nil || findingFor(rep, gitgate.ChanContent) == nil || rep.Commits != 2 {
		t.Fatalf("a git replace must not hide an object: %v %s", err, describe(rep))
	}
}

func TestScanReadsEveryCommitAndTagHeader(t *testing.T) {
	f := newFixture(t, true, "")
	tree := f.git(nil, "", "-C", f.repo, "rev-parse", "HEAD^{tree}")
	raw := func(extra string) string {
		return "tree " + tree + "\nparent " + f.base + "\nauthor Test Dev <dev@example.com> 1700000000 +0000\n" +
			"committer Test Dev <dev@example.com> 1700000000 +0000\n" + extra + "\nmessage\n"
	}
	cases := map[string]string{
		"unknown header": "x-note owner Zorbo\n",
		"gpgsig":         "gpgsig -----BEGIN PGP SIGNATURE-----\n Comment: Zorbo laptop\n \n abcdef\n -----END PGP SIGNATURE-----\n",
		"mergetag":       "mergetag object " + f.base + "\n type commit\n tag v1\n tagger Zorbo Quux <rq@example.com> 1700000000 +0000\n \n release\n",
	}
	for name, extra := range cases {
		oid := f.git(nil, raw(extra), "-C", f.repo, "hash-object", "-t", "commit", "-w", "--stdin")
		rep, err := gitgate.ScanRefs(f.repo, nil, []string{oid}, []string{f.base}, termOpts(t))
		if err != nil || len(rep.Findings) == 0 {
			t.Fatalf("%s: a header must be scanned: %v %s", name, err, describe(rep))
		}
		assertNoLeak(t, rep, err, secretTerm, "Quux")
	}
	clean := f.git(nil, raw(""), "-C", f.repo, "hash-object", "-t", "commit", "-w", "--stdin")
	if rep, err := gitgate.ScanRefs(f.repo, nil, []string{clean}, []string{f.base}, termOpts(t)); err != nil || len(rep.Findings) != 0 {
		t.Fatalf("control: a clean crafted commit passes: %v %s", err, describe(rep))
	}
	// A NUL in a commit message cannot be used to dodge the text scan.
	nul := f.git(nil, raw("")+"owner Zorbo\x00", "-C", f.repo, "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	if rep, _ := gitgate.ScanRefs(f.repo, nil, []string{nul}, []string{f.base}, termOpts(t)); findingFor(rep, gitgate.ChanMessage) == nil {
		t.Fatalf("a NUL byte in a commit object must be a finding, not a skip")
	}
}

func TestScanTagOfTagChain(t *testing.T) {
	f := newFixture(t, true, "")
	f.git(identityEnv(placeholderID, identity{"Zorbo Quux", "dev@example.com"}), "", "-C", f.repo, "tag", "-a", "inner", "-m", "inner", f.base)
	f.git(identityEnv(placeholderID, placeholderID), "", "-C", f.repo, "tag", "-a", "outer", "-m", "outer", "refs/tags/inner")
	outer := f.git(nil, "", "-C", f.repo, "rev-parse", "refs/tags/outer")
	rep, err := gitgate.ScanRefs(f.repo, nil, []string{outer}, []string{f.base}, termOpts(t))
	if err != nil || findingFor(rep, gitgate.ChanTagTaggerName) == nil {
		t.Fatalf("a tag of a tag: the inner tagger must be scanned: %v %s", err, describe(rep))
	}
}

func TestMarkerNeverHidesTermsAndIsIgnoredOutsideFileContent(t *testing.T) {
	marker := " export-denylist: " + "ok"
	f := newFixture(t, true, "")
	f.commit(commitSpec{Msg: "feat: marked\n\nSigned-off-by: Carol <" + personalEmail + ">" + marker + "\nasked by Zorbo" + marker + "\n",
		Files: map[string]string{
			"file.txt":        "owner Zorbo" + marker + "\n",
			"ip.txt":          "host=" + "10." + "1.2.3" + marker + "\n",
			"dir/zorbo-notes": "x\n",
		}})
	rep, err := f.scan(f.base+"..HEAD", termOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	var contentLiteral, contentIP, msgEmail, msgLiteral, path bool
	for _, fd := range rep.Findings {
		switch {
		case fd.Channel == gitgate.ChanContent && fd.File == "file.txt" && fd.Scrub == "literal":
			contentLiteral = true
		case fd.Channel == gitgate.ChanContent && fd.File == "ip.txt":
			contentIP = true
		case fd.Channel == gitgate.ChanMessage && fd.Scrub == "email":
			msgEmail = true
		case fd.Channel == gitgate.ChanMessage && fd.Scrub == "literal":
			msgLiteral = true
		case fd.Channel == gitgate.ChanPath:
			path = true
		}
	}
	if !contentLiteral {
		t.Fatalf("the marker must never hide a private term in file content: %s", describe(rep))
	}
	if contentIP {
		t.Fatalf("file content keeps the marker for the universal scrubs: %s", describe(rep))
	}
	if !msgEmail || !msgLiteral || !path {
		t.Fatalf("commit message and path must not honour the marker (email=%v term=%v path=%v): %s", msgEmail, msgLiteral, path, describe(rep))
	}
	// PR text and ref names too.
	if got := gitgate.ScanText([]byte("by Zorbo"+marker+"\nmail "+personalEmail+marker+"\n"), termOpts(t)); len(got) != 2 {
		t.Fatalf("PR text must not honour the marker: %+v", got)
	}
}

// Stale tracking refs say nothing: the remote is asked. After `git remote set-url` to a fresh
// repository the whole history is new there.
func TestPrePushFreshRemoteScansEverythingDespiteStaleTrackingRefs(t *testing.T) {
	f := newFixture(t, true, "")
	f.setTerms(secretTerm + "\n")
	f.commit(commitSpec{Msg: "feat: old leak", Files: map[string]string{"old.txt": "owner Zorbo\n"}})
	f.git(nil, "", "-C", f.repo, "push", "-q", "origin", "main") // remote-tracking ref now covers the leak
	fresh := filepath.Join(f.root, "fresh.git")
	f.git(nil, "", "init", "--bare", "-b", "main", fresh)
	f.git(nil, "", "-C", f.repo, "remote", "set-url", "origin", fresh)
	tip := head(f)

	err := gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
		gitgate.PrePushOptions{RemoteURL: fresh})
	if err == nil || !strings.Contains(err.Error(), "content old.txt:1") {
		t.Fatalf("history the fresh remote lacks must be scanned despite the stale tracking ref: %v", err)
	}
	assertNoLeak(t, gitgate.RangeReport{}, err, secretTerm)
	// Control: the original remote really has it.
	if err := gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
		gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote}); err != nil {
		t.Fatalf("nothing is new to the original remote: %v", err)
	}
	// An unreachable remote scans more, never less.
	err = gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
		gitgate.PrePushOptions{RemoteURL: filepath.Join(f.root, "does-not-exist.git")})
	if err == nil {
		t.Fatal("an unreachable remote must not shrink the scan")
	}
}

// A single root commit pushed to a fresh remote: how a repository is first published.
func TestPrePushRootOnlyRepositoryToFreshRemote(t *testing.T) {
	root := hermeticGit(t)
	repo, remote := filepath.Join(root, "repo"), filepath.Join(root, "fresh.git")
	_ = os.MkdirAll(repo, 0o755)
	run := func(env []string, stdin string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run(nil, "", "init", "--bare", "-b", "main", remote)
	run(nil, "", "-C", repo, "init", "-b", "main")
	run(nil, "", "-C", repo, "config", "log.showRoot", "false")
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("owner Zorbo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(nil, "", "-C", repo, "add", "-A")
	run(identityEnv(placeholderID, placeholderID), "root\n", "-C", repo, "commit", "-q", "-F", "-")
	tip := run(nil, "", "-C", repo, "rev-parse", "HEAD")
	list := filepath.Join(root, "terms.txt")
	_ = os.WriteFile(list, []byte(secretTerm+"\n"), 0o600)
	t.Setenv("OPSKIT_DENYLIST_LITERALS", list)
	err := gitgate.RunPrePushWithOptions(repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
		gitgate.PrePushOptions{RemoteURL: remote})
	if err == nil || !strings.Contains(err.Error(), "content a.txt:1") || !strings.Contains(err.Error(), "1 new commit(s)") {
		t.Fatalf("the root commit must be scanned: %v", err)
	}
}

// Which repositories: public by the checked-out file, by a pushed tip, by an old tip, or by the
// remote's default branch; private ones behave as before unless the env list is set.
func TestPrePushWhichRepositoriesAreScanned(t *testing.T) {
	badMeta := commitSpec{Msg: "feat: x", Author: identity{"Carol", personalEmail}}
	push := func(f *fixture, tip, oldTip string) error {
		return gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", oldTip)),
			gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote})
	}
	publicYAML := "version: 1\nprofile: standard\npublic_repo: true\n"
	privateYAML := "version: 1\nprofile: standard\n"

	t.Run("private repository behaves exactly as before", func(t *testing.T) {
		f := newFixture(t, false, "")
		tip := f.commit(badMeta)
		if err := push(f, tip, zeroSHAForTest); err != nil {
			t.Fatalf("no new scan in a private repository: %v", err)
		}
	})
	t.Run("env list set arms a private repository", func(t *testing.T) {
		f := newFixture(t, false, "")
		f.setTerms(secretTerm + "\n")
		tip := f.commit(commitSpec{Msg: "feat: x", Files: map[string]string{"n.txt": "owner Zorbo\n"}})
		if err := push(f, tip, zeroSHAForTest); err == nil || !strings.Contains(err.Error(), "content n.txt:1") {
			t.Fatalf("the env list applies to any repository: %v", err)
		}
	})
	t.Run("public in an old tip, private in the new one", func(t *testing.T) {
		f := newFixture(t, true, "")
		old := f.commit(commitSpec{Msg: "feat: pushed public state"})
		tip := f.commit(commitSpec{Msg: "feat: flip", Files: map[string]string{".opskit.yaml": privateYAML}, Author: identity{"Carol", personalEmail}})
		if err := push(f, tip, old); err == nil || !strings.Contains(err.Error(), "author-email") {
			t.Fatalf("flipping the flag in the same push must not switch the scan off: %v", err)
		}
	})
	t.Run("public only in the pushed tip", func(t *testing.T) {
		f := newFixture(t, false, "")
		tip := f.commit(commitSpec{Msg: "feat: publish", Files: map[string]string{".opskit.yaml": publicYAML}, Author: identity{"Carol", personalEmail}})
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", f.base) // checked out: private again
		if err := push(f, tip, zeroSHAForTest); err == nil || !strings.Contains(err.Error(), "author-email") {
			t.Fatalf("a pushed tip that says public arms the scan: %v", err)
		}
	})
	t.Run("public on the remote's default branch", func(t *testing.T) {
		f := newFixture(t, true, "")
		f.git(nil, "", "-C", f.repo, "push", "-q", "origin", "main") // remote default branch: public
		f.git(nil, "", "-C", f.repo, "checkout", "-q", "-b", "topic")
		tip := f.commit(commitSpec{Msg: "feat: flip", Files: map[string]string{".opskit.yaml": privateYAML}, Author: identity{"Carol", personalEmail}})
		if err := push(f, tip, zeroSHAForTest); err == nil || !strings.Contains(err.Error(), "author-email") {
			t.Fatalf("the remote's default branch says public: %v", err)
		}
	})
}

func TestListThroughALinkIntoTheRepositoryIsRefused(t *testing.T) {
	f := newFixture(t, true, "")
	inside := filepath.Join(f.repo, "terms.txt")
	if err := os.WriteFile(inside, []byte(secretTerm+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, listPath string) {
		t.Setenv("OPSKIT_DENYLIST_LITERALS", listPath)
		if _, _, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil || !strings.Contains(err.Error(), "inside the repository") {
			t.Fatalf("a link into the repository must refuse: %v", err)
		}
	}
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(f.root, "link.txt")
		if err := os.Symlink(inside, link); err != nil {
			t.Skipf("cannot create symlinks here: %v", err)
		}
		check(t, link)
	})
	t.Run("junction", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("junctions are Windows only")
		}
		junction := filepath.Join(f.root, "junction")
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, f.repo).CombinedOutput(); err != nil {
			t.Skipf("cannot create a junction: %v %s", err, out)
		}
		check(t, filepath.Join(junction, "terms.txt"))
	})
}

// TestScanOneRootCommitOfAGeneratedTree: a single root commit over a generated tree (a few dozen
// files in nested directories, one planted term on the last line of the last file) is scanned
// completely and found. The tree is small on purpose: the scan's cost is lines times regexes,
// and CI runs this under the race detector, so the test must not scale with the repository's
// size. The time is logged, never asserted: the report counts no objects or bytes to bound, a
// hang ends in the scan's own deadline (DefaultRangeTimeout) as an error, and real timings are
// measured with a plain binary.
func TestScanOneRootCommitOfAGeneratedTree(t *testing.T) {
	f := newFixture(t, true, "")
	f.git(nil, "", "-C", f.repo, "checkout", "-q", "--orphan", "gen")
	f.git(nil, "", "-C", f.repo, "rm", "-rfq", ".")
	const files, lines = 36, 80
	tree := map[string]string{}
	var last string
	for i := 0; i < files; i++ {
		var b strings.Builder
		for l := 1; l <= lines; l++ {
			fmt.Fprintf(&b, "file %d line %d: nothing private on this line, just filler text\n", i, l)
		}
		last = fmt.Sprintf("pkg%d/sub/file%d.txt", i%6, i)
		tree[last] = b.String()
	}
	tree[last] = strings.TrimSuffix(tree[last], "\n") + " owner Zorbo\n" // the last line of the last file
	root := f.commit(commitSpec{Msg: "root", Files: tree})

	start := time.Now()
	rep, err := gitgate.ScanRefs(f.repo, nil, []string{root}, nil, termOpts(t))
	elapsed := time.Since(start)
	if err != nil || rep.Commits != 1 || len(rep.Findings) != 1 {
		t.Fatalf("root scan: %v %s", err, describe(rep))
	}
	if got := rep.Findings[0]; got.Channel != gitgate.ChanContent || got.File != last || got.Line != lines {
		t.Fatalf("the planted term must be found at %s:%d, got %s", last, lines, got)
	}
	t.Logf("scanned a %d-file root commit in %s", files, elapsed)
}
