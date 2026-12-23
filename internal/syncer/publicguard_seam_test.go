package syncer_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// fakeGit stands in for git: an index (index, or indexErr) and ignore rules that keep every asked
// path out by a positive rule in .git/info/exclude unless ignore says otherwise. These tests rely
// on no file system behavior, so they hold alike on Linux, macOS and Windows.
type fakeGit struct {
	index     []repos.IndexEntry
	indexErr  error
	ignore    func(rel string) repos.IgnoreMatch
	ignoreErr error
}

func (g *fakeGit) Index(context.Context, string) ([]repos.IndexEntry, error) {
	return g.index, g.indexErr
}

func (g *fakeGit) CheckIgnore(_ context.Context, _ string, rels []string) (map[string]repos.IgnoreMatch, error) {
	if g.ignoreErr != nil {
		return nil, g.ignoreErr
	}
	out := map[string]repos.IgnoreMatch{}
	for i, r := range rels {
		if g.ignore != nil {
			out[r] = g.ignore(r)
			continue
		}
		out[r] = repos.IgnoreMatch{Source: ".git/info/exclude", Line: i + 1, Pattern: "/" + r}
	}
	return out, nil
}

// countingGit counts the git processes a real Git starts: one per call.
type countingGit struct {
	inner          repos.Git
	index, ignores int
}

func (g *countingGit) Index(ctx context.Context, dir string) ([]repos.IndexEntry, error) {
	g.index++
	return g.inner.Index(ctx, dir)
}

func (g *countingGit) CheckIgnore(ctx context.Context, dir string, rels []string) (map[string]repos.IgnoreMatch, error) {
	g.ignores++
	return g.inner.CheckIgnore(ctx, dir, rels)
}

// TestPublicGuardGitTimeoutRefuses: git that runs out of its time bound (listing the index, or
// asking the ignore rules) is no answer, so every private target counts as published; following
// the fix line (a git that works) then syncs clean. The bound's own path is proven here with a
// fake; every other test lifts it.
func TestPublicGuardGitTimeoutRefuses(t *testing.T) {
	ctx := context.Background()
	deadline := fmt.Errorf("%w: no answer within 5s", repos.ErrGitUnanswered)
	for name, git := range map[string]*fakeGit{
		"index":  {indexErr: deadline},
		"ignore": {ignoreErr: deadline},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			eng := f.engine(claude.New())
			eng.Git = git
			res, err := eng.Apply(ctx, f.opts(false))
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			item, _ := findItem(res.Items, "AGENTS.md")
			if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "git did not answer") {
				t.Fatalf("want a refusal saying git did not answer, got %s (%s)", item.Action, item.Reason)
			}
			if strings.Contains(f.read("AGENTS.md"), privateText) {
				t.Fatal("AGENTS.md written although git did not answer")
			}
			// The fix line: with a git that works, sync again.
			eng.Git = repos.NewGit(testGitTimeout)
			if res, err := eng.Apply(ctx, f.opts(false)); err != nil || res.Refused != 0 {
				t.Fatalf("with a working git: refused=%d err=%v%s", res.Refused, err, rows(res.Items))
			}
			if hits := f.stagedPrivate(); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardNoRuleAfterTheBlockRefuses: with opskit's block on disk, a private target git
// reports no rule for is published: Apply writes it only when git says a positive rule keeps it
// out. Following the fix line (preserve_paths) then syncs clean.
func TestPublicGuardNoRuleAfterTheBlockRefuses(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	eng := f.engine(claude.New())
	eng.Git = &fakeGit{ignore: func(rel string) repos.IgnoreMatch {
		if rel == "AGENTS.md" {
			return repos.IgnoreMatch{}
		}
		return repos.IgnoreMatch{Source: ".git/info/exclude", Line: 2, Pattern: "/" + rel}
	}}
	if plan, err := eng.Plan(ctx, f.opts(false)); err != nil || plan.Refused != 0 {
		t.Fatalf("predicting, no rule yet means the block will cover it: refused=%d err=%v", plan.Refused, err)
	}
	res, err := eng.Apply(ctx, f.opts(false))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	item, _ := findItem(res.Items, "AGENTS.md")
	if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "does not report AGENTS.md as ignored") {
		t.Fatalf("want refuse_private for no rule, got %s (%s)", item.Action, item.Reason)
	}
	if res.Refused == 0 || strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatalf("refused=%d; AGENTS.md:\n%s", res.Refused, f.read("AGENTS.md"))
	}
	f.opskit(true, "preserve_paths:\n  - AGENTS.md\n")
	if res, err = eng.Apply(ctx, f.opts(false)); err != nil || res.Refused != 0 {
		t.Fatalf("after the fix line: refused=%d err=%v%s", res.Refused, err, rows(res.Items))
	}
}

// TestPublicGuardGitProcessCount: how many git processes the guard starts. None outside a public
// repository or without private text; with private text one index listing and one ignore check
// per plan, also for a real sync, which asks the ignore rules only after writing the block.
func TestPublicGuardGitProcessCount(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name          string
		public        bool
		private       bool
		run           string
		index, ignore int
	}{
		{"not public, sync", false, true, "apply", 0, 0},
		{"public, no private text, sync --dry-run", true, false, "dry-run", 0, 0},
		{"public, no private text, plan (doctor)", true, false, "plan", 0, 0},
		{"public, no private text, sync", true, false, "apply", 0, 0},
		{"public, private text, sync --dry-run", true, true, "dry-run", 1, 1},
		{"public, private text, plan (doctor)", true, true, "plan", 1, 1},
		{"public, private text, sync", true, true, "apply", 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(tc.public, "")
			if tc.private {
				f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			}
			git := &countingGit{inner: repos.NewGit(testGitTimeout)}
			eng := f.engine(claude.New())
			eng.Git = git
			opts := f.opts(false)
			var err error
			switch tc.run {
			case "plan":
				_, err = eng.Plan(ctx, opts)
			case "dry-run":
				opts.DryRun = true
				_, err = eng.Apply(ctx, opts)
			default:
				_, err = eng.Apply(ctx, opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			if git.index != tc.index || git.ignores != tc.ignore {
				t.Fatalf("git processes: index=%d ignore=%d, want %d and %d", git.index, git.ignores, tc.index, tc.ignore)
			}
		})
	}
}
