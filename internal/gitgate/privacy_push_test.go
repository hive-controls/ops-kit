package gitgate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func updateLine(localRef, localSHA, remoteRef, remoteSHA string) string {
	return localRef + " " + localSHA + " " + remoteRef + " " + remoteSHA + "\n"
}

func (f *fixture) prePush(stdin string) error {
	f.t.Helper()
	return gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(stdin), gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote, DataDir: os.Getenv("OPSKIT_DATA_DIR")})
}

// scanPush scans what pushing the updates would publish, taking what the remote has from the
// remote itself (ls-remote) plus the old tips, as the hook does.
func (f *fixture) scanPush(updates ...gitgate.PushUpdate) (gitgate.RangeReport, error) {
	f.t.Helper()
	var tips, refs, known []string
	for _, line := range strings.Split(f.git(nil, "", "-C", f.repo, "ls-remote", f.remote), "\n") {
		if oid, _, ok := strings.Cut(line, "\t"); ok {
			known = append(known, oid)
		}
	}
	for _, u := range updates {
		tips, refs = append(tips, u.LocalSHA), append(refs, u.RemoteRef)
		if u.RemoteSHA != zeroSHAForTest {
			known = append(known, u.RemoteSHA)
		}
	}
	return gitgate.ScanRefs(f.repo, refs, tips, known, gitgate.RangeOptions{PublicRepo: true, Terms: mustParseTerms(f.t, secretTerm+"\n")})
}

func head(f *fixture) string { return f.git(nil, "", "-C", f.repo, "rev-parse", "HEAD") }

// TestPrePushShapes walks the ways a push can publish commits: new branch, update, force
// push, delete, lightweight and annotated tags, and a branch whose name leaks.
func TestPrePushShapes(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: the pre-push scan over every push shape")
	}
	f := newFixture(t, true, "")
	f.setTerms(secretTerm + "\n")
	f.git(nil, "", "-C", f.repo, "push", "-q", "origin", "main")
	leak := []string{secretTerm}

	f.git(nil, "", "-C", f.repo, "checkout", "-q", "-b", "feat")
	clean1 := f.commit(commitSpec{Msg: "feat: one", Files: map[string]string{"a.txt": "one\n"}})
	bad1 := f.commit(commitSpec{Msg: "feat: two", Files: map[string]string{"b.txt": "owner Zorbo\n"}})

	t.Run("new branch with a bad commit is refused", func(t *testing.T) {
		err := f.prePush(updateLine("refs/heads/feat", bad1, "refs/heads/feat", zeroSHAForTest))
		if err == nil || !strings.Contains(err.Error(), "content b.txt:1 [literal]") || !strings.Contains(err.Error(), "2 new commit(s)") {
			t.Fatalf("want an added-line refusal over 2 new commits, got %v", err)
		}
		assertNoLeak(t, gitgate.RangeReport{}, err, leak...)
	})
	t.Run("new branch with only clean commits passes", func(t *testing.T) {
		if err := f.prePush(updateLine("refs/heads/feat", clean1, "refs/heads/feat", zeroSHAForTest)); err != nil {
			t.Fatalf("clean new branch must pass: %v", err)
		}
	})

	// Publish the bad commit the way a bypassed hook would, so it is on the remote.
	f.git(nil, "", "-C", f.repo, "push", "-q", "origin", "feat")
	clean2 := f.commit(commitSpec{Msg: "feat: three", Files: map[string]string{"c.txt": "three\n"}})

	t.Run("update scans only commits the remote lacks", func(t *testing.T) {
		rep, err := f.scanPush(gitgate.PushUpdate{LocalRef: "refs/heads/feat", LocalSHA: clean2, RemoteRef: "refs/heads/feat", RemoteSHA: bad1})
		if err != nil || rep.Commits != 1 || len(rep.Findings) != 0 {
			t.Fatalf("history already on the remote must not be rescanned: %v %s", err, describe(rep))
		}
		if err := f.prePush(updateLine("refs/heads/feat", clean2, "refs/heads/feat", bad1)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("update with a new bad commit is refused", func(t *testing.T) {
		bad2 := f.commit(commitSpec{Msg: "fix: leak", Author: identity{"Zorbo Quux", "dev@example.com"}})
		err := f.prePush(updateLine("refs/heads/feat", bad2, "refs/heads/feat", clean2))
		if err == nil || !strings.Contains(err.Error(), "author-name") || !strings.Contains(err.Error(), "1 new commit(s)") {
			t.Fatalf("want author-name refusal over exactly the new commit, got %v", err)
		}
		assertNoLeak(t, gitgate.RangeReport{}, err, leak...)
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", clean2)
	})
	t.Run("force push scans the rewritten commits only", func(t *testing.T) {
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", f.base)
		rewritten := f.commit(commitSpec{Msg: "feat: rewritten", Files: map[string]string{"d.txt": "fine\n"}})
		if err := f.prePush(updateLine("refs/heads/feat", rewritten, "refs/heads/feat", clean2)); err != nil {
			t.Fatalf("clean force push must pass: %v", err)
		}
		badRewrite := f.commit(commitSpec{Msg: "feat: rewritten again", Files: map[string]string{"e.txt": "Zorbo\n"}})
		rep, err := f.scanPush(gitgate.PushUpdate{LocalRef: "refs/heads/feat", LocalSHA: badRewrite, RemoteRef: "refs/heads/feat", RemoteSHA: clean2})
		if err != nil || rep.Commits != 2 || findingFor(rep, gitgate.ChanContent) == nil {
			t.Fatalf("force push with a bad commit: %v %s", err, describe(rep))
		}
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", rewritten)
	})
	t.Run("an unknown old remote sha is tolerated", func(t *testing.T) {
		unknown := strings.Repeat("ab", 20)
		if err := f.prePush(updateLine("refs/heads/feat", head(f), "refs/heads/feat", unknown)); err != nil {
			t.Fatalf("a remote tip we never fetched must not break the scan: %v", err)
		}
	})
	t.Run("deleting a ref publishes nothing", func(t *testing.T) {
		if err := f.prePush(updateLine("(delete)", zeroSHAForTest, "refs/heads/"+secretTerm+"-gone", bad1)); err != nil {
			t.Fatalf("delete must pass: %v", err)
		}
	})
	t.Run("branch name", func(t *testing.T) {
		err := f.prePush(updateLine("refs/heads/"+secretTerm+"-feature", head(f), "refs/heads/"+secretTerm+"-feature", zeroSHAForTest))
		if err == nil || !strings.Contains(err.Error(), gitgate.ChanRefName) {
			t.Fatalf("want a ref-name refusal, got %v", err)
		}
		assertNoLeak(t, gitgate.RangeReport{}, err, leak...)
		if err := f.prePush(updateLine("refs/heads/ok-feature", head(f), "refs/heads/ok-feature", zeroSHAForTest)); err != nil {
			t.Fatalf("control: a clean branch name passes: %v", err)
		}
	})
	t.Run("lightweight tag", func(t *testing.T) {
		f.git(nil, "", "-C", f.repo, "tag", "v-light", bad1)
		rep, err := f.scanPush(gitgate.PushUpdate{LocalRef: "refs/tags/v-light", LocalSHA: bad1, RemoteRef: "refs/tags/v-light", RemoteSHA: zeroSHAForTest})
		if err != nil || rep.Commits != 0 {
			t.Fatalf("bad1 is already on the remote, nothing new: %v %s", err, describe(rep))
		}
		unpushed := f.commit(commitSpec{Msg: "feat: tagged", Files: map[string]string{"t.txt": "Zorbo\n"}})
		f.git(nil, "", "-C", f.repo, "tag", "v-light2", unpushed)
		rep, err = f.scanPush(gitgate.PushUpdate{LocalRef: "refs/tags/v-light2", LocalSHA: unpushed, RemoteRef: "refs/tags/v-light2", RemoteSHA: zeroSHAForTest})
		if err != nil || findingFor(rep, gitgate.ChanContent) == nil {
			t.Fatalf("a tag pointing at an unpushed bad commit is refused: %v %s", err, describe(rep))
		}
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", "HEAD~1")
	})
	t.Run("annotated tag tagger and message", func(t *testing.T) {
		tip := head(f)
		f.git(identityEnv(placeholderID, identity{"Zorbo Quux", personalEmail}), "", "-C", f.repo, "tag", "-a", "v-ann", "-m", "release for Zorbo", tip)
		tagSHA := f.git(nil, "", "-C", f.repo, "rev-parse", "refs/tags/v-ann")
		rep, err := f.scanPush(gitgate.PushUpdate{LocalRef: "refs/tags/v-ann", LocalSHA: tagSHA, RemoteRef: "refs/tags/v-ann", RemoteSHA: zeroSHAForTest})
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range []string{gitgate.ChanTagTaggerName, gitgate.ChanTagTaggerEmail, gitgate.ChanTagMessage} {
			if findingFor(rep, ch) == nil {
				t.Fatalf("annotated tag: want a %s finding, got %s", ch, describe(rep))
			}
		}
		assertNoLeak(t, rep, nil, secretTerm, "Quux", personalEmail)

		f.git(identityEnv(placeholderID, placeholderID), "", "-C", f.repo, "tag", "-a", "v-clean", "-m", "release 1", tip)
		cleanTag := f.git(nil, "", "-C", f.repo, "rev-parse", "refs/tags/v-clean")
		rep, err = f.scanPush(gitgate.PushUpdate{LocalRef: "refs/tags/v-clean", LocalSHA: cleanTag, RemoteRef: "refs/tags/v-clean", RemoteSHA: zeroSHAForTest})
		if err != nil || len(rep.Findings) != 0 {
			t.Fatalf("control: a clean annotated tag passes: %v %s", err, describe(rep))
		}
	})
}

func TestPrePushRepoConfigCannotDisableTheList(t *testing.T) {
	bad := func(f *fixture) string {
		return f.commit(commitSpec{Msg: "feat: x", Files: map[string]string{"x.txt": "owner Zorbo\n"}})
	}

	f := newFixture(t, true, "policy:\n  git_gate: false\n")
	f.setTerms(secretTerm + "\n")
	sha := bad(f)
	if err := f.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err == nil || !strings.Contains(err.Error(), "content") {
		t.Fatalf("git_gate: false must not switch the private list off: %v", err)
	}

	// Control: with no list configured the repository's own opt-out still applies, once a human approved it.
	g := newFixture(t, true, "policy:\n  git_gate: false\n")
	sha = g.commit(commitSpec{Msg: "feat: x", Author: identity{"Carol", personalEmail}})
	if err := g.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err == nil || !strings.Contains(err.Error(), "git-gate trust --policy") {
		t.Fatalf("an unapproved git_gate: false leaves the gate on and names the approval command: %v", err)
	}
	approvePolicy(t, g.repo, "git_gate:false")
	if err := g.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err != nil {
		t.Fatalf("no list configured and git_gate false approved: the opt-out stands: %v", err)
	}

	// A repository cannot name a list: the key is not in its schema.
	h := newFixture(t, true, "private_terms_file: /tmp/x\n")
	_, _, err := gitgate.RangeOptionsForRepo(paths.Default(), h.repo, false, nil)
	if err == nil {
		t.Fatal(".opskit.yaml must not be able to point at a terms file")
	}
}

func TestTermsFailClosed(t *testing.T) {
	clean := func(f *fixture) string {
		return f.commit(commitSpec{Msg: "feat: clean", Files: map[string]string{"ok.txt": "fine\n"}})
	}
	t.Run("configured but missing", func(t *testing.T) {
		f := newFixture(t, true, "")
		t.Setenv("OPSKIT_DENYLIST_LITERALS", filepath.Join(f.root, "gone.txt"))
		sha := clean(f)
		if err := f.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("pre-push must refuse: %v", err)
		}
		msg := filepath.Join(f.root, "MSG")
		_ = os.WriteFile(msg, []byte("feat: clean\n"), 0o644)
		if err := gitgate.RunCommitMsg(f.repo, msg); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("commit-msg must refuse: %v", err)
		}
		f.git(nil, "", "-C", f.repo, "reset", "-q", "--soft", "HEAD~1")
		if err := gitgate.RunPreCommitWithOptions(f.repo, "", gitgate.PreCommitOptions{DataDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("pre-commit must refuse: %v", err)
		}
	})
	t.Run("empty list", func(t *testing.T) {
		f := newFixture(t, true, "")
		f.setTerms("# nothing here\n\n")
		_, status, err := gitgate.ResolveTerms(paths.Default(), f.repo, true)
		if err == nil || !strings.Contains(err.Error(), "no terms") || status.Loaded {
			t.Fatalf("empty list must refuse: %v %+v", err, status)
		}
	})
	t.Run("relative path", func(t *testing.T) {
		f := newFixture(t, true, "")
		t.Setenv("OPSKIT_DENYLIST_LITERALS", "terms.txt")
		if _, _, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Fatalf("relative path must refuse: %v", err)
		}
	})
	t.Run("list inside the repository", func(t *testing.T) {
		f := newFixture(t, true, "")
		inside := filepath.Join(f.repo, "terms.txt")
		if err := os.WriteFile(inside, []byte(secretTerm+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OPSKIT_DENYLIST_LITERALS", inside)
		if _, _, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil || !strings.Contains(err.Error(), "inside the repository") {
			t.Fatalf("a list inside the repo must refuse: %v", err)
		}
	})
	t.Run("profile key", func(t *testing.T) {
		f := newFixture(t, true, "")
		cfg := os.Getenv("OPSKIT_CONFIG_DIR")
		if err := os.MkdirAll(cfg, 0o755); err != nil {
			t.Fatal(err)
		}
		profile := filepath.Join(cfg, "profile.yaml")
		missing := filepath.Join(f.root, "no-list.txt")
		if err := os.WriteFile(profile, []byte("version: 1\nprivate_terms_file: "+filepath.ToSlash(missing)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, st, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil || st.Source != gitgate.TermsSourceProfile {
			t.Fatalf("configured-but-missing profile list must refuse: %v %+v", err, st)
		}
		// An unparsable or unreadable profile is an error for a public repository, never "no list".
		if err := os.WriteFile(profile, []byte("version: 1\nprivate_terms_file: [not, a, string]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil {
			t.Fatal("an unparsable profile must refuse, not read as unconfigured")
		}
		if err := os.Remove(profile); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(profile, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err == nil {
			t.Fatal("an unreadable profile must refuse, not read as unconfigured")
		}
		if err := os.Remove(profile); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(profile, []byte("version: 1\nprivate_terms_file: "+filepath.ToSlash(missing)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Private repositories do not read the profile list at all.
		if terms, st, err := gitgate.ResolveTerms(paths.Default(), f.repo, false); err != nil || terms != nil || st.Configured() {
			t.Fatalf("non-public repo: %v %v %+v", terms, err, st)
		}
		list := filepath.Join(f.root, "list.txt")
		if err := os.WriteFile(list, []byte(secretTerm+"\nquux\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(profile, []byte("version: 1\nprivate_terms_file: "+filepath.ToSlash(list)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		terms, st, err := gitgate.ResolveTerms(paths.Default(), f.repo, true)
		if err != nil || terms == nil || !st.Loaded || st.Count != 2 || st.Source != gitgate.TermsSourceProfile {
			t.Fatalf("profile list must load: %v %+v", err, st)
		}
		// The env override wins over the profile.
		other := filepath.Join(f.root, "other.txt")
		_ = os.WriteFile(other, []byte("only-one\n"), 0o600)
		t.Setenv("OPSKIT_DENYLIST_LITERALS", other)
		if _, st, err := gitgate.ResolveTerms(paths.Default(), f.repo, true); err != nil || st.Source != gitgate.TermsSourceEnv || st.Count != 1 {
			t.Fatalf("env override: %v %+v", err, st)
		}
	})
	t.Run("not configured runs only the universal scrubs", func(t *testing.T) {
		f := newFixture(t, true, "")
		terms, st, err := gitgate.ResolveTerms(paths.Default(), f.repo, true)
		if err != nil || terms != nil || st.Configured() {
			t.Fatalf("unset must be (nil, none, nil): %v %v %+v", terms, err, st)
		}
		sha := f.commit(commitSpec{Msg: "feat: x", Files: map[string]string{"x.txt": "owner Zorbo\n"}})
		if err := f.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err != nil {
			t.Fatalf("without a list a name is not a finding: %v", err)
		}
		sha = f.commit(commitSpec{Msg: "feat: y", Author: identity{"Carol", personalEmail}})
		if err := f.prePush(updateLine("refs/heads/topic", sha, "refs/heads/topic", zeroSHAForTest)); err == nil || !strings.Contains(err.Error(), "author-email") {
			t.Fatalf("universal metadata rule still applies: %v", err)
		}
	})
}

func TestPreCommitAndCommitMsgSeeTerms(t *testing.T) {
	f := newFixture(t, true, "")
	f.setTerms(secretTerm + "\n")
	pc := func() error {
		return gitgate.RunPreCommitWithOptions(f.repo, "", gitgate.PreCommitOptions{DataDir: t.TempDir()})
	}

	if err := os.WriteFile(filepath.Join(f.repo, "ok.txt"), []byte("fine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", "ok.txt")
	if err := pc(); err != nil {
		t.Fatalf("control: clean staged file passes: %v", err)
	}

	if err := os.WriteFile(filepath.Join(f.repo, "leak.txt"), []byte("owner Zorbo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", "leak.txt")
	err := pc()
	if err == nil || !strings.Contains(err.Error(), "leak.txt:1 [literal]") || strings.Contains(strings.ToLower(err.Error()), secretTerm) {
		t.Fatalf("staged blob with a term must be refused without echoing it: %v", err)
	}
	f.git(nil, "", "-C", f.repo, "reset", "-q", "leak.txt")

	marker := " export-denylist: " + "ok"
	if err := os.WriteFile(filepath.Join(f.repo, "marked.txt"), []byte("owner Zorbo"+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", "marked.txt")
	if err := pc(); err == nil || !strings.Contains(err.Error(), "marked.txt:1 [literal]") {
		t.Fatalf("the marker must not hide a term from pre-commit: %v", err)
	}
	f.git(nil, "", "-C", f.repo, "reset", "-q", "marked.txt")

	if err := os.WriteFile(filepath.Join(f.repo, "wide.txt"), []byte("o\x00w\x00n\x00e\x00r\x00 \x00Z\x00o\x00r\x00b\x00o\x00\n\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", "wide.txt")
	if err := pc(); err == nil || !strings.Contains(err.Error(), "wide.txt [literal]") {
		t.Fatalf("a UTF-16 file must be checked for terms at commit time too: %v", err)
	}
	f.git(nil, "", "-C", f.repo, "reset", "-q", "wide.txt")

	if err := os.WriteFile(filepath.Join(f.repo, secretTerm+"-notes.txt"), []byte("harmless\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", secretTerm+"-notes.txt")
	err = pc()
	if err == nil || !strings.Contains(err.Error(), "path matches a private term") || strings.Contains(strings.ToLower(err.Error()), secretTerm) {
		t.Fatalf("staged path with a term must be refused without echoing it: %v", err)
	}

	msg := filepath.Join(f.root, "MSG")
	if err := os.WriteFile(msg, []byte("feat: asked by Zorbo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = gitgate.RunCommitMsg(f.repo, msg)
	if err == nil || strings.Contains(strings.ToLower(err.Error()), secretTerm) {
		t.Fatalf("commit message with a term must be refused without echoing it: %v", err)
	}
	if err := os.WriteFile(msg, []byte("feat: asked by Zorbo"+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(f.repo, msg); err == nil {
		t.Fatal("commit messages do not honour the marker")
	}
	if err := os.WriteFile(msg, []byte("feat: fine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(f.repo, msg); err != nil {
		t.Fatalf("control: clean message passes: %v", err)
	}
}

// A private repository without a list must push without any network: the pre-push gate may
// not run `git ls-remote` just to find out whether the remote's default branch is public.
// GIT_TRACE records every git the gate starts, including children of the hook.
func TestPrePushPrivateRepositoryNeverAsksTheRemote(t *testing.T) {
	lsRemoteCalls := func(trace string) int {
		raw, _ := os.ReadFile(trace)
		return strings.Count(string(raw), "ls-remote")
	}
	run := func(f *fixture, tip string) string {
		trace := filepath.Join(f.root, "trace.txt")
		t.Setenv("GIT_TRACE", trace)
		err := gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
			gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote})
		if err != nil {
			t.Fatalf("push: %v", err)
		}
		return trace
	}

	f := newFixture(t, false, "")
	tip := f.commit(commitSpec{Msg: "feat: x", Author: identity{"Carol", personalEmail}})
	if n := lsRemoteCalls(run(f, tip)); n != 0 {
		t.Fatalf("a private repository with no list must not call ls-remote, saw %d", n)
	}

	// Control: the instrument sees ls-remote when a scan is going to run.
	g := newFixture(t, true, "")
	tip = g.commit(commitSpec{Msg: "feat: y"})
	if n := lsRemoteCalls(run(g, tip)); n == 0 {
		t.Fatal("control: a public repository asks the remote what it has, and the trace must show it")
	}
}
