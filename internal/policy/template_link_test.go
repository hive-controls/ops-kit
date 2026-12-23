package policy_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// templateLinkRepo makes a repository whose ".env.example" is a link to a file of that name in folder (a folder
// under a made-up home), and whose "cfg" is a link to folder itself; the made-up home's "cfg" is a link to folder
// too, and the home folder the resolver reads ("~") is the made-up home for the rest of the test. It returns the
// repository and the target.
func templateLinkRepo(t *testing.T, folder string) (repo, target string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	dir := filepath.Join(home, filepath.FromSlash(folder))
	repo = filepath.Join(root, "repo")
	for _, d := range []string{dir, repo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target = filepath.Join(dir, ".env.example")
	if err := os.WriteFile(target, []byte("MADE_UP_VALUE=not-a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{filepath.Join(repo, "cfg"), filepath.Join(home, "cfg")} {
		if err := os.Symlink(dir, link); err != nil {
			t.Skipf("cannot create a symbolic link here: %v", err)
		}
	}
	if err := os.Symlink(target, filepath.Join(repo, ".env.example")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	t.Setenv("HOME", home)        // os.UserHomeDir on Linux and macOS
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	return repo, target
}

func readToolDecision(repo, p string) policy.Result {
	return policy.Evaluate(policy.Request{ToolName: "Read", Paths: []string{p}, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
}

// The inline scripts below whose path holds a "/" end with a harmless expression after the read (", 1/2"), so the
// path is judged by where it leads, not refused by its spelling alone.
const (
	pyHomeCfg   = `python3 -c "import os; print(open(os.path.expanduser('~/cfg/.env.example')).read(), 1/2)"`
	rubyHomeCfg = `ruby -e "puts File.read(File.expand_path('~/cfg/.env.example')), 1/2"`
)

// A dot-env template name exempts a file only when neither the name as written nor the file it leads to lies in a
// secret folder: an inline script reading a link named like a template that leads into one is refused, as cat and the
// Read tool are.
func TestTemplateLinkIntoASecretFolder(t *testing.T) {
	B, P := policy.DialectBash, policy.DialectPowerShell
	// The path written out in full names the folder itself; for the overrides folder a stricter rule refuses it first.
	for folder, absRule := range map[string]string{".ssh": "secret-file-access", ".opskit/overrides": "override-tamper"} {
		t.Run(folder, func(t *testing.T) {
			repo, target := templateLinkRepo(t, folder)
			expectDecisions(t, repo, "secret-file-access", []shellCase{
				{B, `python3 -c "print(open('.env.example').read())"`},
				{B, `node -e "console.log(require('fs').readFileSync('.env.example', 'utf8'))"`},
				{P, `python3 -c "print(open('.env.example').read())"`},
				{B, `python3 -c "print(open('cfg/.env.example').read(), 1/2)"`},
				{B, pyHomeCfg},
				{B, rubyHomeCfg},
				{P, pyHomeCfg},
				{B, `cat .env.example`},
				{B, `cat cfg/.env.example`},
				{P, `Get-Content .env.example`},
			}, nil)
			expectDecisions(t, repo, absRule, []shellCase{{B, `python3 -c "print(open('` + filepath.ToSlash(target) + `').read(), 1/2)"`}}, nil)
			for _, p := range []string{filepath.Join(repo, ".env.example"), filepath.Join(repo, "cfg", ".env.example")} {
				if res := readToolDecision(repo, p); res.Decision != policy.DecisionDeny || res.RuleID != "secret-file-access" {
					t.Errorf("Read %s: got %s %s (%s), want deny secret-file-access", p, res.Decision, res.RuleID, res.Reason)
				}
			}
		})
	}
}

// On Windows a path rooted without a drive letter (\dir) is on the working folder's drive: the repository's link
// spelled so leads to the same file.
func TestTemplateLinkIntoASecretFolderWithoutADrive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a path rooted without a drive letter is a Windows spelling; elsewhere it is an ordinary absolute path")
	}
	for _, folder := range []string{".ssh", ".opskit/overrides"} {
		t.Run(folder, func(t *testing.T) {
			repo, _ := templateLinkRepo(t, folder)
			noDrive := filepath.ToSlash(repo[len(filepath.VolumeName(repo)):])
			if first, _, _ := strings.Cut(strings.TrimPrefix(noDrive, "/"), "/"); len(first) == 1 {
				t.Skipf("the folder %q without its drive reads as the MSYS drive form /%s/", noDrive, first)
			}
			expectDecisions(t, repo, "secret-file-access", []shellCase{
				{policy.DialectBash, `python3 -c "print(open('` + noDrive + `/.env.example').read(), 1/2)"`},
			}, nil)
		})
	}
}

// Controls: a template that is a file of the repository, and a link named like a template whose target is a
// template in an ordinary folder (also reached through the home folder), are read by an inline script.
func TestTemplateOutsideASecretFolderStaysReadable(t *testing.T) {
	B, P := policy.DialectBash, policy.DialectPowerShell
	inline := []shellCase{
		{B, `python3 -c "print(open('.env.example').read())"`},
		{B, `node -e "console.log(require('fs').readFileSync('.env.example', 'utf8'))"`},
		{P, `python3 -c "print(open('.env.example').read())"`},
	}
	t.Run("regular file", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, ".env.example"), []byte("MADE_UP_VALUE=not-a-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		expectDecisions(t, repo, "", nil, inline)
	})
	t.Run("link to an ordinary folder", func(t *testing.T) {
		repo, _ := templateLinkRepo(t, "shared/config")
		expectDecisions(t, repo, "", nil, append(inline, shellCase{B, pyHomeCfg}, shellCase{B, rubyHomeCfg}))
	})
}
