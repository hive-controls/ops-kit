package syncer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// ignoringGit is a git with an empty index whose ignore rules keep every asked path out.
type ignoringGit struct{}

func (ignoringGit) Index(context.Context, string) ([]repos.IndexEntry, error) { return nil, nil }

func (ignoringGit) CheckIgnore(_ context.Context, _ string, rels []string) (map[string]repos.IgnoreMatch, error) {
	out := map[string]repos.IgnoreMatch{}
	for i, r := range rels {
		out[r] = repos.IgnoreMatch{Source: ".git/info/exclude", Line: i + 1, Pattern: "/" + r}
	}
	return out, nil
}

// TestPublicGuardJudgesTheNameGitSees: the lock key drops a trailing space that the file's name
// keeps, so opskit's block would name another file. The guard compares each part of the path with
// the name git is asked about and refuses such a file, predicting and applying alike. No file is created: the same on Linux, macOS
// and Windows (where a name cannot end with a space at all).
func TestPublicGuardJudgesTheNameGitSees(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		path    string
		refused bool
	}{
		{"same name", "notes.md", false},
		{"trailing space", "notes.md ", true},
	} {
		for _, predict := range []bool{true, false} {
			b := harness.IRBundle{Opskit: formats.OpskitConfig{PublicRepo: true, Projection: "local"}}
			g := newPublicGuard(context.Background(), b, harness.Target{RepoRoot: root}, nil, ignoringGit{})
			ch := harness.PlannedChange{Scope: harness.ScopeRepo, Adapter: "unknown", LockKey: "notes.md", Path: filepath.Join(root, tc.path)}
			out := g.judge([]harness.PlannedChange{ch}, predict)
			if !predict {
				for k, it := range g.confirm() {
					out[k] = it
				}
			}
			item, refused := out[scopeKey{scope: harness.ScopeRepo, lockKey: "notes.md"}]
			if refused != tc.refused {
				t.Fatalf("%s, predict=%t: refused=%t, want %t (%s)", tc.name, predict, refused, tc.refused, item.Reason)
			}
		}
	}
}
