package repos

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestTrackedFilesFailsClosedInsideARepository: a git that fails or never answers inside a
// repository is an error (the caller then treats every file as tracked), never an empty list;
// outside any repository there is nothing git could publish.
func TestTrackedFilesFailsClosedInsideARepository(t *testing.T) {
	notStarted := errors.New(`exec: "git": executable file not found in $PATH`)
	timedOut := errors.Join(ErrGitUnanswered, errors.New("no answer within 5s"))
	dubious := fakeAnswer{code: 128, errOut: "fatal: detected dubious ownership in repository"}
	type answers = map[string]fakeAnswer
	cases := []struct {
		name       string
		withGitDir bool
		git        answers
		want       []string
		wantErr    bool
	}{
		{"index listed", true, answers{"ls-files --cached": {out: "AGENTS.md\x00docs/a b.md\x00"}}, []string{"AGENTS.md", "docs/a b.md"}, false},
		{"empty index", true, answers{"ls-files --cached": {out: ""}}, nil, false},
		{"git refuses the repository", true, answers{"ls-files --cached": dubious}, nil, true},
		{"git missing inside a repository", true, answers{"ls-files --cached": {fail: notStarted}}, nil, true},
		{"git does not answer", true, answers{"ls-files --cached": {fail: timedOut}}, nil, true},
		{"no repository at all", false, answers{"ls-files --cached": {code: 128, errOut: "fatal: not a git repository"}}, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := slugTestRoot(t, tc.withGitDir)
			git := scriptedGit(tc.git)
			if a := tc.git["ls-files --cached"]; a.code == 0 && a.fail == nil {
				// A NUL-separated listing cannot pass through the helper's environment: answer in process.
				git = func(context.Context, string, ...string) (string, error) { return a.out, nil }
			}
			got, err := trackedFiles(context.Background(), git, root)
			if tc.wantErr {
				if err == nil || !errors.Is(err, ErrGitUnanswered) || !strings.Contains(err.Error(), "list tracked files") {
					t.Fatalf("want an ErrGitUnanswered error, got %v (files %v)", err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
