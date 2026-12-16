package gitgate

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// probeSaysPublic: whatever it cannot read counts as public, because scanning more is the safe
// error. Only a clean "nothing public here" answer returns false.
func TestProbeSaysPublicErrorPathsScanMore(t *testing.T) {
	blob := func(body string) string { return "abc blob " + strconv.Itoa(len(body)) + "\n" + body + "\n" }
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{"empty output", "", false},
		{"missing", "abc:.opskit.yaml missing\n", false},
		{"private file", blob("version: 1\nprofile: standard\n"), false},
		{"public file", blob("version: 1\npublic_repo: true\n"), true},
		{"unparsable yaml", blob("a: [unclosed\n"), true},
		{"truncated body", "abc blob 40\nversion: 1\n", true},
		{"truncated header", "abc blob 4", true},
		{"bad size", "abc blob NaN\n", true},
		{"oversized", "abc blob " + strconv.Itoa(maxProbeBytes+1) + "\n", true},
		{"private after missing", "x:.opskit.yaml missing\n" + blob("version: 1\n"), false},
		{"public after private", blob("version: 1\n") + blob("public_repo: true\n"), true},
	}
	for _, c := range cases {
		if got := probeSaysPublic([]byte(c.out)); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestAnyPublicAtFailedGitCountsAsPublic(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if !anyPublicAt(dir, []string{strings.Repeat("ab", 20)}) {
		t.Fatal("a cat-file that fails must scan, not skip")
	}
	if anyPublicAt(t.TempDir(), nil) {
		t.Fatal("no candidates, nothing to probe")
	}
}
