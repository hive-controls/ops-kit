package policy_test

import (
	"slices"
	"sort"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

func gitFindings(repo, cmd string) []string {
	d := policy.Decide(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo,
		Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}}, AnalysisTimeout: testAnalysisTimeout})
	var out []string
	for _, f := range d.Findings() {
		out = append(out, f.RuleID+"|"+f.ActionKey)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// After "--" main stopped reading a push's words; the floor now reads them as refspecs only: what main found is
// still found, and a "+" refspec or a ":<protected>" refspec there is judged by main's own refspec checks.
func TestGitPushAfterDoubleDash(t *testing.T) {
	repo := t.TempDir()
	for _, c := range []struct {
		cmd       string
		main, now []string // main's findings (recorded in the net) and the findings now
	}{
		{"git push --force -- ext::sh main", // an option before "--" counts as on main
			[]string{"git-force-push|git:push:force", "git-protected-push|git:push:protected:main"},
			[]string{"git-force-push|git:push:force", "git-protected-push|git:push:protected:main"}},
		{"git push origin -- :main", // main's protected-push finding stays; the refspec delete is added
			[]string{"git-protected-push|git:push:protected:main"},
			[]string{"git-force-push|git:push:delete:main", "git-protected-push|git:push:protected:main"}},
		{"git push origin -- +feature", nil, []string{"git-force-push|git:push:force"}},
		{"git push origin -- -f", nil, nil}, // a branch named "-f", not the option
		{"git push origin -- --delete main", nil, []string{"git-protected-push|git:push:protected:main"}},
	} {
		got := gitFindings(repo, c.cmd)
		for _, f := range c.main {
			if !slices.Contains(got, f) {
				t.Errorf("%q: lost main's finding %s (got %v)", c.cmd, f, got)
			}
		}
		if !slices.Equal(got, c.now) {
			t.Errorf("%q: findings %v, want %v", c.cmd, got, c.now)
		}
	}
}

// --config-env as its own word takes the next word only when it can be a setting (not an option, holding a "="):
// any other next word is read as main read it, so what main found is still found. core.hooksPath is refused by its
// name alone, also when its value comes from an environment variable.
func TestGitConfigEnvTakesOnlyASettingWord(t *testing.T) {
	repo := t.TempDir()
	hooks := []string{"git-no-verify|git:hooksPath"}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"git --config-env -c 'core.hooksPath=/tmp/h' status", hooks},
		{"git --config-env -c'core.hooksPath=/tmp/h' status", hooks},
		{"git --config-env config 'core.hooksPath' '/tmp/h'", hooks},
		{"git --config-env -C . -c 'core.hooksPath=/tmp/h' status", hooks},
		{"git -C . --config-env -c 'core.hooksPath=/tmp/h' push origin feature", hooks},
		{"git --config-env core.hooksPath=HOOKS status", hooks},
		{"git --config-env=core.hooksPath=HOOKS status", hooks},
		{"git --config-env core.askpass=ASKPASS fetch origin", nil},
		{"git --config-env status", nil},
	} {
		if got := gitFindings(repo, c.cmd); !slices.Equal(got, c.want) {
			t.Errorf("%q: findings %v, want %v", c.cmd, got, c.want)
		}
	}
}

// remote.<name>.mirror makes a push a mirror push only when it is true; git reads an empty value ("key=") as false.
// A key with no "=" (true to git) is not read by the floor: SECURITY.md lists it.
func TestGitMirrorSettingValue(t *testing.T) {
	repo := t.TempDir()
	force := []string{"git-force-push|git:push:force"}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"git -c remote.origin.mirror=true push origin", force},
		{"git -c remote.origin.mirror=yes push origin", force},
		{"git -c remote.origin.mirror= push origin", nil},
		{"git -c remote.origin.mirror=false push origin", nil},
	} {
		if got := gitFindings(repo, c.cmd); !slices.Equal(got, c.want) {
			t.Errorf("%q: findings %v, want %v", c.cmd, got, c.want)
		}
	}
}

// gitLongOption counts any prefix of a refused option, so an ordinary long option that is a prefix of none of them
// must stay allowed, in full and in its "=value" form.
func TestGitOrdinaryLongOptionsStayAllowed(t *testing.T) {
	repo := t.TempDir()
	for _, cmd := range []string{
		"git push --all origin", "git push --branches origin", "git push --tags origin", "git push --follow-tags origin feature",
		"git push --atomic origin feature", "git push --no-atomic origin feature", "git push --dry-run origin feature",
		"git push --porcelain origin feature", "git push --progress origin feature", "git push --quiet origin feature",
		"git push --verbose origin feature", "git push --set-upstream origin feature", "git push --repo=origin feature",
		"git push --thin origin feature", "git push --no-thin origin feature", "git push --verify origin feature",
		"git push --signed=if-asked origin feature", "git push --no-signed origin feature", "git push --recurse-submodules=check origin feature",
		"git push --push-option=ci.skip origin feature", "git push --ipv4 origin feature", "git push --ipv6 origin feature",
		"git push --no-force-with-lease origin feature", "git push --no-force-if-includes origin feature",
		"git switch feature", "git switch --create feature", "git switch -c feature", "git switch --detach HEAD~1",
		"git switch --guess feature", "git switch --no-guess feature", "git switch --track origin/feature",
		"git switch --no-track -c feature", "git switch --orphan gh-pages", "git switch --merge feature",
		"git switch --conflict=diff3 feature", "git switch --quiet feature", "git switch --progress feature",
		"git switch --recurse-submodules feature", "git switch --ignore-other-worktrees feature",
		"git switch --force-create feature", "git switch -C feature origin/main", // resets a branch, keeps the working tree
		"git worktree remove ../wt", "git worktree add --force ../wt feature", "git worktree prune",
		"git read-tree HEAD", "git read-tree -m HEAD", "git read-tree -m -u HEAD", "git read-tree --reset HEAD",
		"git read-tree -u --prefix=sub/ HEAD", "git read-tree -u --recurse-submodules HEAD", "git read-tree -n -u -m HEAD",
	} {
		if got := gitFindings(repo, cmd); len(got) != 0 {
			t.Errorf("%q: want no finding, got %v", cmd, got)
		}
	}
}
