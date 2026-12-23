package repos

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestIndexFailsClosedInsideARepository: a git that fails or never answers inside a
// repository is an error (the caller then treats every file as tracked), never an empty list, and
// says which kind of failure it was; outside any repository the error is ErrNoRepository.
func TestIndexFailsClosedInsideARepository(t *testing.T) {
	notStarted := errors.New(`exec: "git": executable file not found in $PATH`)
	timedOut := errors.Join(ErrGitUnanswered, errors.New("no answer within 5s"))
	dubious := fakeAnswer{code: 128, errOut: "fatal: detected dubious ownership in repository"}
	type answers = map[string]fakeAnswer
	cases := []struct {
		name       string
		withGitDir bool
		git        answers
		want       []IndexEntry
		wantErr    bool
		refused    bool
	}{
		{"index listed", true, answers{"ls-files --cached": {out: "H AGENTS.md\x00S docs/a b.md\x00h kept.md\x00"}}, []IndexEntry{{Path: "AGENTS.md"}, {Path: "docs/a b.md", Hidden: true}, {Path: "kept.md", Hidden: true}}, false, false},
		{"empty index", true, answers{"ls-files --cached": {out: ""}}, nil, false, false},
		{"git refuses the repository", true, answers{"ls-files --cached": dubious}, nil, true, true},
		{"git missing inside a repository", true, answers{"ls-files --cached": {fail: notStarted}}, nil, true, false},
		{"git does not answer", true, answers{"ls-files --cached": {fail: timedOut}}, nil, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := slugTestRoot(t, tc.withGitDir)
			git := scriptedGit(tc.git)
			if a := tc.git["ls-files --cached"]; a.code == 0 && a.fail == nil {
				// A NUL-separated listing cannot pass through the helper's environment: answer in process.
				git = func(context.Context, string, ...string) (string, error) { return a.out, nil }
			}
			got, err := indexEntries(context.Background(), git, root)
			if tc.wantErr {
				if err == nil || !errors.Is(err, ErrGitUnanswered) || !strings.Contains(err.Error(), "list tracked files") {
					t.Fatalf("want an ErrGitUnanswered error, got %v (entries %+v)", err, got)
				}
				if errors.Is(err, ErrGitRefused) != tc.refused || errors.Is(err, ErrNoRepository) {
					t.Fatalf("refused=%t, want %t: %v", errors.Is(err, ErrGitRefused), tc.refused, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestIndexNoRepository: with no .git at or above the folder there is no index, which is not
// the same as an empty one, so the answer is ErrNoRepository.
func TestIndexNoRepository(t *testing.T) {
	root := slugTestRoot(t, false)
	git := scriptedGit(map[string]fakeAnswer{"ls-files --cached": {code: 128, errOut: "fatal: not a git repository"}})
	if got, err := indexEntries(context.Background(), git, root); !errors.Is(err, ErrNoRepository) || got != nil {
		t.Fatalf("got %+v, %v; want ErrNoRepository", got, err)
	}
}
