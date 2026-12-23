package policy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// templateLinkRepo makes a repository whose ".env.example" is a link to a file of that name in folder (a folder
// under a made-up home), and whose "cfg" is a link to folder itself. It returns the repository and the target.
func templateLinkRepo(t *testing.T, folder string) (repo, target string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "home", filepath.FromSlash(folder))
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
	if err := os.Symlink(target, filepath.Join(repo, ".env.example")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	if err := os.Symlink(dir, filepath.Join(repo, "cfg")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	return repo, target
}

func readToolDecision(repo, p string) policy.Result {
	return policy.Evaluate(policy.Request{ToolName: "Read", Paths: []string{p}, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
}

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
				{B, `python3 -c "print(open('cfg/.env.example').read())"`},
				{B, `cat .env.example`},
				{B, `cat cfg/.env.example`},
				{P, `Get-Content .env.example`},
			}, nil)
			expectDecisions(t, repo, absRule, []shellCase{{B, `python3 -c "print(open('` + filepath.ToSlash(target) + `').read())"`}}, nil)
			for _, p := range []string{filepath.Join(repo, ".env.example"), filepath.Join(repo, "cfg", ".env.example")} {
				if res := readToolDecision(repo, p); res.Decision != policy.DecisionDeny || res.RuleID != "secret-file-access" {
					t.Errorf("Read %s: got %s %s (%s), want deny secret-file-access", p, res.Decision, res.RuleID, res.Reason)
				}
			}
		})
	}
}

// Controls: a template that is a file of the repository, and a link named like a template whose target is a
// template in an ordinary folder, are read by an inline script.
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
		expectDecisions(t, repo, "", nil, inline)
	})
}
