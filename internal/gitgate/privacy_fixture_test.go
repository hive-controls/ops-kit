package gitgate_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/gitgate"
)

// Fake private data. Nothing here is a real name, address or host. Addresses are built
// from parts so this file does not trip the repository's own denylist.
const secretTerm = "zorbo"

var (
	personalEmail  = "carol" + "@" + "mail-corp.net"
	termEmail      = secretTerm + "@" + "mail-corp.net"
	placeholderID  = identity{"Test Dev", "dev@example.com"}
	noreplyEmail   = "12345+carol@users.noreply.github.com"
	aiTrailerLine  = "Co-Authored-" + "By: Claude <noreply@anthropic.com>"
	zeroSHAForTest = strings.Repeat("0", 40)
)

type identity struct{ name, email string }

// hermeticGit isolates HOME, global git config, system config and every opskit input so a
// test never reads or writes the developer's machine.
func hermeticGit(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	gitconfig := filepath.Join(home, "gitconfig")
	if err := os.WriteFile(gitconfig, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("GIT_CONFIG_GLOBAL", gitconfig)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(root, "cfg"))
	t.Setenv("OPSKIT_DATA_DIR", filepath.Join(root, "data"))
	t.Setenv(denylist.EnvTermsFile, "")
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_DIR", "GIT_WORK_TREE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	return root
}

type fixture struct {
	t      *testing.T
	root   string
	repo   string
	remote string
	base   string
}

func newFixture(t *testing.T, publicRepo bool, extraYAML string) *fixture {
	t.Helper()
	root := hermeticGit(t)
	f := &fixture{t: t, root: root, repo: filepath.Join(root, "repo"), remote: filepath.Join(root, "remote.git")}
	for _, d := range []string{f.repo, f.remote} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.git(nil, "", "-C", f.remote, "init", "--bare", "-b", "main")
	f.git(nil, "", "-C", f.repo, "init", "-b", "main")
	f.git(nil, "", "-C", f.repo, "remote", "add", "origin", f.remote)
	yaml := "version: 1\nprofile: standard\n"
	if publicRepo {
		yaml += "public_repo: true\n"
	}
	yaml += extraYAML
	f.base = f.commit(commitSpec{Msg: "chore: init", Files: map[string]string{".opskit.yaml": yaml, "README.md": "# demo\n"}})
	return f
}

func (f *fixture) git(env []string, stdin string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

type commitSpec struct {
	Author, Committer identity
	Msg               string
	Files             map[string]string
}

// commit writes the files, commits them with the given identities (placeholders by default)
// and returns the new sha.
func (f *fixture) commit(c commitSpec) string {
	f.t.Helper()
	if c.Author == (identity{}) {
		c.Author = placeholderID
	}
	if c.Committer == (identity{}) {
		c.Committer = placeholderID
	}
	if c.Msg == "" {
		c.Msg = "chore: change"
	}
	for rel, body := range c.Files {
		full := filepath.Join(f.repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	env := identityEnv(c.Author, c.Committer)
	f.git(env, "", "-C", f.repo, "add", "-A")
	f.git(env, c.Msg, "-C", f.repo, "commit", "--allow-empty", "--no-verify", "-F", "-")
	return f.git(nil, "", "-C", f.repo, "rev-parse", "HEAD")
}

func identityEnv(author, committer identity) []string {
	return []string{
		"GIT_AUTHOR_NAME=" + author.name, "GIT_AUTHOR_EMAIL=" + author.email,
		"GIT_COMMITTER_NAME=" + committer.name, "GIT_COMMITTER_EMAIL=" + committer.email,
	}
}

// setTerms writes a terms file outside the repository and points the env override at it.
func (f *fixture) setTerms(body string) string {
	f.t.Helper()
	p := filepath.Join(f.root, "terms.txt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.t.Setenv(denylist.EnvTermsFile, p)
	return p
}

func mustParseTerms(t *testing.T, body string) *denylist.Terms {
	t.Helper()
	terms, err := denylist.ParseTerms([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return terms
}

// scan scans a revision range such as `<base>..HEAD` (or one revision: all history).
func (f *fixture) scan(rng string, opts gitgate.RangeOptions) (gitgate.RangeReport, error) {
	f.t.Helper()
	tips, known, err := gitgate.ParseRange(rng)
	if err != nil {
		f.t.Fatal(err)
	}
	return gitgate.ScanRefs(f.repo, nil, tips, known, opts)
}

// assertNoLeak fails when any needle appears in anything a caller could print: the JSON
// payload, each rendered finding, or the error text.
func assertNoLeak(t *testing.T, rep gitgate.RangeReport, err error, needles ...string) {
	t.Helper()
	raw, _ := json.Marshal(rep)
	var all strings.Builder
	all.Write(raw)
	for _, f := range rep.Findings {
		all.WriteString("\n" + f.String())
	}
	if err != nil {
		all.WriteString("\n" + err.Error())
	}
	hay := strings.ToLower(all.String())
	for _, n := range needles {
		if strings.Contains(hay, strings.ToLower(n)) {
			t.Fatalf("output leaks %q:\n%s", n, all.String())
		}
	}
}

func findingFor(rep gitgate.RangeReport, channel string) *gitgate.RangeFinding {
	for i := range rep.Findings {
		if rep.Findings[i].Channel == channel {
			return &rep.Findings[i]
		}
	}
	return nil
}

func describe(rep gitgate.RangeReport) string {
	var parts []string
	for _, f := range rep.Findings {
		parts = append(parts, f.String())
	}
	return fmt.Sprintf("%d commit(s), findings: %s", rep.Commits, strings.Join(parts, " | "))
}

// installFailingGit puts a `git` first on PATH that behaves like git except that
// `cat-file --batch-check` exits 137. It is the test binary itself, copied and renamed.
func installFailingGit(t *testing.T) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "git"
	if runtime.GOOS == "windows" {
		name = "git.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(fakeGitEnv, real)
}

// setProfileTerms names the list in the machine profile (the durable setting), not in the env.
func (f *fixture) setProfileTerms(body string) {
	f.t.Helper()
	list := filepath.Join(f.root, "profile-terms.txt")
	if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
	cfg := os.Getenv("OPSKIT_CONFIG_DIR")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		f.t.Fatal(err)
	}
	yaml := "version: 1\nprivate_terms_file: " + filepath.ToSlash(list) + "\n"
	if err := os.WriteFile(filepath.Join(cfg, "profile.yaml"), []byte(yaml), 0o600); err != nil {
		f.t.Fatal(err)
	}
}
