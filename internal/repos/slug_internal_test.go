package repos

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestGitHelperProcess is not a test: it is the stand-in git the slug tests run as a subprocess,
// so a real *exec.ExitError (with real stderr) reaches the classification code on every OS.
func TestGitHelperProcess(t *testing.T) {
	if os.Getenv("REPOS_GIT_HELPER") != "1" {
		return
	}
	_, _ = os.Stdout.WriteString(os.Getenv("REPOS_GIT_OUT"))
	_, _ = os.Stderr.WriteString(os.Getenv("REPOS_GIT_ERR"))
	code, _ := strconv.Atoi(os.Getenv("REPOS_GIT_CODE"))
	os.Exit(code)
}

// fakeAnswer is what the scripted git says to one subcommand: exit code, stdout, stderr, or a
// runner-level failure (git never ran, or did not answer in time).
type fakeAnswer struct {
	code   int
	out    string
	errOut string
	fail   error
}

func scriptedGit(answers map[string]fakeAnswer) gitFunc {
	return func(ctx context.Context, dir string, args ...string) (string, error) {
		key := args[0]
		if key != "config" {
			key += " " + args[1]
		}
		a, ok := answers[key]
		if !ok {
			panic("unscripted git call " + strings.Join(args, " ")) // proves the normal path stays at one process
		}
		if a.fail != nil {
			return "", a.fail
		}
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGitHelperProcess$")
		cmd.Env = append(os.Environ(),
			"REPOS_GIT_HELPER=1",
			"REPOS_GIT_CODE="+strconv.Itoa(a.code),
			"REPOS_GIT_OUT="+a.out,
			"REPOS_GIT_ERR="+a.errOut,
		)
		out, err := cmd.Output()
		return string(out), err
	}
}

func slugTestRoot(t *testing.T, withGitDir bool) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "folder-name")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if withGitDir {
		if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestResolveProjectSlugClassifiesGitOutcomes(t *testing.T) {
	timedOut := errors.Join(ErrGitUnanswered, errors.New("no answer within 2s"))
	notStarted := errors.New(`exec: "git": executable file not found in $PATH`)
	dubious := fakeAnswer{code: 128, errOut: "fatal: detected dubious ownership in repository\nTo add an exception for this directory, call:\n\tgit config --global --add safe.directory X"}
	type answers = map[string]fakeAnswer
	cases := []struct {
		name       string
		withGitDir bool
		git        answers
		wantSlug   string
		wantErr    string // substring; empty means no error
	}{
		{"origin answered, one process", true, answers{"config": {out: "https://example.com/org/canonical-svc.git\n"}}, "canonical-svc", ""},
		{"unset origin in a repository git accepts keeps folder name", true, answers{"config": {code: 1}, "rev-parse --git-dir": {out: ".git\n"}}, "folder-name", ""},
		{"unset origin where git refuses the repository is not an answer", true, answers{"config": {code: 1}, "rev-parse --git-dir": dubious}, "", "safe.directory"},
		{"unset origin without any .git needs no second process", false, answers{"config": {code: 1}}, "folder-name", ""},
		{"not a git repository without .git keeps folder name", false, answers{"config": {code: 128, errOut: "fatal: not a git repository"}}, "folder-name", ""},
		{"broken .git is unanswered", true, answers{"config": {code: 128, errOut: "fatal: not a git repository: /gone"}}, "", "not a git repository"},
		{"git cannot start outside a repository keeps folder name", false, answers{"config": {fail: notStarted}}, "folder-name", ""},
		{"timeout is an error outside a repository too", false, answers{"config": {fail: timedOut}}, "", "git did not answer"},
		{"timeout is an error inside a repository", true, answers{"config": {fail: timedOut}}, "", "git did not answer"},
		{"git cannot start inside a repository", true, answers{"config": {fail: notStarted}}, "", "executable file not found"},
		{"fatal error inside a repository", true, answers{"config": dubious}, "", "dubious ownership"},
		{"unexpected exit status", true, answers{"config": {code: 3, errOut: "error: bad config line 1"}}, "", "git exited 3"},
		{"verification timeout", true, answers{"config": {code: 1}, "rev-parse --git-dir": {fail: timedOut}}, "", "git did not answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := slugTestRoot(t, tc.withGitDir)
			got, err := resolveProjectSlug(context.Background(), scriptedGit(tc.git), root, "")
			if tc.wantErr == "" {
				if err != nil || got != tc.wantSlug {
					t.Fatalf("slug = %q, err = %v; want %q, nil", got, err, tc.wantSlug)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrGitUnanswered) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want ErrGitUnanswered containing %q", err, tc.wantErr)
			}
			if got != "" {
				t.Fatalf("slug = %q on error; an unanswered git must never yield an identity", got)
			}
		})
	}
}

func TestResolveGitProjectSlugClassifiesGitOutcomes(t *testing.T) {
	timedOut := errors.Join(ErrGitUnanswered, errors.New("no answer within 2s"))
	type answers = map[string]fakeAnswer
	cases := []struct {
		name       string
		withGitDir bool
		answers    answers
		wantSlug   string
		wantErr    bool
	}{
		{"inside a worktree", true, answers{"rev-parse --show-toplevel": {out: "TOP\n"}, "config": {out: "git@example.com:org/svc.git\n"}}, "svc", false},
		{"not a worktree is not an error", false, answers{"rev-parse --show-toplevel": {code: 128, errOut: "fatal: not a git repository"}}, "", false},
		{"rev-parse timeout", true, answers{"rev-parse --show-toplevel": {fail: timedOut}}, "", true},
		{"origin lookup timeout after rev-parse answered", true, answers{"rev-parse --show-toplevel": {out: "TOP\n"}, "config": {fail: timedOut}}, "", true},
		{"refusal inside a repository", true, answers{"rev-parse --show-toplevel": {code: 128, errOut: "fatal: detected dubious ownership"}}, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := slugTestRoot(t, tc.withGitDir)
			if top, ok := tc.answers["rev-parse --show-toplevel"]; ok && top.out != "" {
				top.out = root + "\n"
				tc.answers["rev-parse --show-toplevel"] = top
			}
			got, err := resolveGitProjectSlug(context.Background(), scriptedGit(tc.answers), root)
			if tc.wantErr {
				if err == nil || !errors.Is(err, ErrGitUnanswered) || got != "" {
					t.Fatalf("slug = %q, err = %v; want empty slug and ErrGitUnanswered", got, err)
				}
				return
			}
			if err != nil || got != tc.wantSlug {
				t.Fatalf("slug = %q, err = %v; want %q, nil", got, err, tc.wantSlug)
			}
		})
	}
}

// blockingGitOnPATH puts a git on PATH that never answers (it spins on shell built-ins until killed),
// the shape of a git starved on a busy machine, without depending on how fast this one is.
func blockingGitOnPATH(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		script := "@echo off\r\n:hang\r\ngoto hang\r\n"
		if err := os.WriteFile(filepath.Join(dir, "git.bat"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\nwhile :; do :; done\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestExecGitTimeoutIsAnErrorNotAnExitStatus(t *testing.T) {
	blockingGitOnPATH(t)
	// Not inside any repository: only the timeout can make this an error, and on Windows a killed
	// git reports exit status 1, which must not be read as "no such remote".
	root := slugTestRoot(t, false)
	started := time.Now()
	got, err := resolveProjectSlug(context.Background(), newExecGit(150*time.Millisecond), root, "")
	if err == nil || !errors.Is(err, ErrGitUnanswered) || got != "" {
		t.Fatalf("slug = %q, err = %v; want empty slug and ErrGitUnanswered after the deadline", got, err)
	}
	if !strings.Contains(err.Error(), "no answer within") {
		t.Fatalf("error should say git gave no answer in time: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("a hung git was not cut off (took %s)", elapsed)
	}
}

func TestExecGitCancelledContextIsAnError(t *testing.T) {
	root := slugTestRoot(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := resolveProjectSlug(ctx, newExecGit(time.Minute), root, "")
	if err == nil || !errors.Is(err, ErrGitUnanswered) || got != "" {
		t.Fatalf("slug = %q, err = %v; want empty slug and ErrGitUnanswered for a cancelled context", got, err)
	}
}
