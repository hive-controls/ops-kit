package syncer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
)

// storedName creates name (a file) in a new folder and returns the one name the folder then lists,
// or "" when the system makes no entry or refuses the name: what this file system does with it.
func storedName(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
		return ""
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		return ""
	}
	return ents[0].Name()
}

// TestPublicGuardPlaceRemovesWhatAppeared: place makes each missing part of a private target empty
// and compares the folder's listing before and after: where the system stored the part otherwise (a
// folder or file with a trailing dot on Windows, a file name with a colon, which Windows makes as a
// file of the first half plus a stream), it removes the entry that really appeared, and the parts
// made before it, so the root lists what it listed before. Where the system keeps the name (Linux,
// macOS), place keeps the empty parts and the change expects the empty file. Relies on: how this
// file system stores each name, asked of it with storedName.
func TestPublicGuardPlaceRemovesWhatAppeared(t *testing.T) {
	for _, tc := range []struct{ rel, pre string }{
		{"plain/SKILL.md", ""},
		{"dot./SKILL.md", ""},
		{"plain/file.md.", ""},
		{"plain/x:y.md", ""},
		{"a:b/SKILL.md", ""},
		// "x" is there already: on Windows the create makes a stream of it and no new entry is listed.
		{"have/x:y.md", "have/x"},
	} {
		rel := tc.rel
		t.Run(rel, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "repo")
			if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
			want := []string{".git"}
			if tc.pre != "" {
				pre := filepath.Join(root, filepath.FromSlash(tc.pre))
				if err := os.MkdirAll(filepath.Dir(pre), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pre, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				want = append(want, strings.Split(tc.pre, "/")[0])
			}
			b := harness.IRBundle{Opskit: formats.OpskitConfig{PublicRepo: true, Projection: "local"}}
			g := newPublicGuard(context.Background(), b, harness.Target{RepoRoot: root}, nil, ignoringGit{})
			ch := harness.PlannedChange{Scope: harness.ScopeRepo, Adapter: "unknown", LockKey: rel, Path: filepath.Join(root, filepath.FromSlash(rel))}
			kept := true
			for _, part := range strings.Split(rel, "/") {
				kept = kept && storedName(t, part) == part
			}
			if out := g.judge([]harness.PlannedChange{ch}, false); len(out) != 0 {
				// A name the system cannot even look up ("a:b" on Windows) is refused before anything is made.
				if it := out[scopeKey{scope: ch.Scope, lockKey: ch.LockKey}]; kept || it.refusal == nil || it.refusal.kind != kindPathRefused {
					t.Fatalf("refused before place: %v", out)
				}
				return
			}
			if len(g.confirm()) != 0 {
				t.Fatal("confirm refused")
			}
			it := PlanItem{Action: ActionCreate, Scope: ch.Scope, LockKey: ch.LockKey, Path: ch.Path, Change: ch}
			made, refusal, refused := g.place(&it)
			if refused == kept {
				t.Fatalf("refused=%v although the system keeps every part as written=%v (%s)", refused, kept, refusal.Reason)
			}
			if refused {
				if got := strings.Join(listNames(root), "|"); got != strings.Join(want, "|") {
					t.Fatalf("after a refusal the root lists %s, want %s", got, strings.Join(want, "|"))
				}
				if _, err := os.Lstat(ch.Path); err == nil {
					t.Fatalf("after a refusal %s is still there", rel)
				}
				return
			}
			if it.Change.ExpectedSHA256 != emptyDigest || len(made) != len(strings.Split(rel, "/"))-strings.Count(tc.pre, "/") {
				t.Fatalf("made=%v expected=%q", made, it.Change.ExpectedSHA256)
			}
			unplace(made)
			if got := strings.Join(listNames(root), "|"); got != strings.Join(want, "|") {
				t.Fatalf("unplace left %s", got)
			}
		})
	}
}

func listNames(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}
