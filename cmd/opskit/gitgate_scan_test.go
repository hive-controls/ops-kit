package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Fake private data; addresses are built from parts so this file passes the repo denylist.
const scanSecretTerm = "zorbo"

var scanPersonalEmail = "carol" + "@" + "mail-corp.net"

func scanGit(t *testing.T, repo string, env []string, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

// scanRepo builds a public repo with a clean base commit and one commit on top whose
// author email, message and added line each leak.
func scanRepo(t *testing.T) (repo, base string) {
	t.Helper()
	tmp := t.TempDir()
	isolateEnv(t, tmp)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(tmp, "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("OPSKIT_DENYLIST_LITERALS", "")
	repo = filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	scanGit(t, repo, nil, "", "init", "-b", "main")
	ident := []string{"GIT_AUTHOR_NAME=Test Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Test Dev", "GIT_COMMITTER_EMAIL=dev@example.com"}
	write := func(rel, body string) {
		if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".opskit.yaml", "version: 1\nprofile: standard\npublic_repo: true\n")
	scanGit(t, repo, nil, "", "add", "-A")
	scanGit(t, repo, ident, "init\n", "commit", "-q", "-F", "-")
	base = scanGit(t, repo, nil, "", "rev-parse", "HEAD")

	write("notes.txt", "the owner is Zorbo\n")
	scanGit(t, repo, nil, "", "add", "-A")
	bad := []string{"GIT_AUTHOR_NAME=Test Dev", "GIT_AUTHOR_EMAIL=" + scanPersonalEmail, "GIT_COMMITTER_NAME=Test Dev", "GIT_COMMITTER_EMAIL=dev@example.com"}
	scanGit(t, repo, bad, "feat: asked by Zorbo\n", "commit", "-q", "-F", "-")
	return repo, base
}

func scanTermsFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "terms.txt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPSKIT_DENYLIST_LITERALS", p)
	return p
}

func TestCLIScanCommitsJSON(t *testing.T) {
	repo, base := scanRepo(t)
	scanTermsFile(t, scanSecretTerm+"\n")

	var out, errb bytes.Buffer
	code := runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--range", base + "..HEAD", "--json"}, strings.NewReader(""), &out, &errb)
	env := requireEnvelope(t, "scan-commits", out.String())
	if code != 1 || env.OK || env.Kind != kindGateCommits || env.Error == nil || env.Error.Code != errCodeGateFindings {
		t.Fatalf("want exit 1 with gate_findings, got code=%d env=%+v", code, env)
	}
	var data struct {
		Commits  int `json:"commits"`
		Findings []struct {
			Channel string `json:"channel"`
			Scrub   string `json:"scrub"`
		} `json:"findings"`
		Terms struct {
			Source string `json:"source"`
			Loaded bool   `json:"loaded"`
			Count  int    `json:"count"`
		} `json:"terms"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range data.Findings {
		seen[f.Channel+"/"+f.Scrub] = true
	}
	for _, want := range []string{"author-email/email", "message/literal", "content/literal"} {
		if !seen[want] {
			t.Fatalf("want %s in %v", want, seen)
		}
	}
	if data.Commits != 1 || !data.Terms.Loaded || data.Terms.Count != 1 || data.Terms.Source != "env" {
		t.Fatalf("payload: %+v", data)
	}
	for _, leak := range []string{scanSecretTerm, "mail-corp", "carol"} {
		if strings.Contains(strings.ToLower(out.String()+errb.String()), leak) {
			t.Fatalf("output leaks %q:\n%s\n%s", leak, out.String(), errb.String())
		}
	}
}

func TestCLIScanCommitsHumanAndClean(t *testing.T) {
	repo, base := scanRepo(t)
	scanTermsFile(t, scanSecretTerm+"\n")

	var out, errb bytes.Buffer
	code := runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--range", base + "..HEAD"}, strings.NewReader(""), &out, &errb)
	if code != 1 || !strings.Contains(out.String(), "author-email") || !strings.Contains(out.String(), "3 finding(s)") {
		t.Fatalf("human output: code=%d\n%s", code, out.String())
	}
	if strings.Contains(strings.ToLower(out.String()+errb.String()), scanSecretTerm) {
		t.Fatalf("human output leaks the term:\n%s", out.String())
	}

	// Control: the clean base alone has nothing to report.
	out.Reset()
	code = runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--range", base, "--json"}, strings.NewReader(""), &out, &errb)
	env := requireEnvelope(t, "scan-commits-clean", out.String())
	if code != 0 || !env.OK {
		t.Fatalf("clean range must pass: code=%d %s", code, out.String())
	}
}

func TestCLIScanCommitsUnconfiguredAndFailClosed(t *testing.T) {
	repo, base := scanRepo(t)

	var out, errb bytes.Buffer
	code := runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--range", base + "..HEAD", "--json"}, strings.NewReader(""), &out, &errb)
	env := requireEnvelope(t, "unconfigured", out.String())
	if code != 1 {
		t.Fatalf("the email still fails without a list: %d", code)
	}
	if len(env.Warnings) != 1 || !strings.Contains(env.Warnings[0], "not configured") {
		t.Fatalf("an unconfigured list must be said out loud: %v", env.Warnings)
	}
	if strings.Contains(out.String(), `"literal"`) {
		t.Fatalf("no list, no literal findings: %s", out.String())
	}

	t.Setenv("OPSKIT_DENYLIST_LITERALS", filepath.Join(t.TempDir(), "gone.txt"))
	out.Reset()
	code = runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--range", base + "..HEAD", "--json"}, strings.NewReader(""), &out, &errb)
	env = requireEnvelope(t, "missing-list", out.String())
	if code != 1 || env.Error == nil || env.Error.Code != errCodeGateRefused || string(env.Data) != "null" {
		t.Fatalf("a configured but missing list must refuse, not scan: code=%d %s", code, out.String())
	}

	out.Reset()
	code = runWithStdin([]string{"git-gate", "scan-commits", "--repo", repo, "--json"}, strings.NewReader(""), &out, &errb)
	env = requireEnvelope(t, "no-range", out.String())
	if code != 2 || env.Error == nil || env.Error.Code != errCodeUsage {
		t.Fatalf("missing --range is a usage error: code=%d %s", code, out.String())
	}
}

func TestCLIScanTextPRBody(t *testing.T) {
	repo, _ := scanRepo(t)
	scanTermsFile(t, scanSecretTerm+"\n")
	footer := "\U0001F916 Gener" + "ated with [Claude Code](https://claude.com/claude-code)"

	var out, errb bytes.Buffer
	code := runWithStdin([]string{"git-gate", "scan-text", "--repo", repo, "--json"}, strings.NewReader("Add the gate\n\nNothing personal.\n\n"+footer+"\n"), &out, &errb)
	if env := requireEnvelope(t, "text-clean", out.String()); code != 0 || !env.OK {
		t.Fatalf("clean PR text with the platform footer must pass: %d %s", code, out.String())
	}

	out.Reset()
	code = runWithStdin([]string{"git-gate", "scan-text", "--repo", repo, "--json"}, strings.NewReader("Title\n\nrequested by Zorbo, mail "+scanPersonalEmail+"\n"), &out, &errb)
	env := requireEnvelope(t, "text-bad", out.String())
	if code != 1 || env.Error == nil || env.Error.Code != errCodeGateFindings || env.Kind != kindGateText {
		t.Fatalf("PR text with a term must fail: %d %s", code, out.String())
	}
	for _, leak := range []string{scanSecretTerm, "mail-corp", "carol"} {
		if strings.Contains(strings.ToLower(out.String()+errb.String()), leak) {
			t.Fatalf("output leaks %q: %s", leak, out.String())
		}
	}
}

// TestPrivacyWorkflow: PR title and body are attacker-controlled. They may reach a script only
// through an environment variable, never spliced into a shell line. The privacy jobs live in
// their own workflow (editing a PR description must not rerun the test suite) and ci.yml is
// left alone.
func TestPrivacyWorkflow(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	wf := read("privacy.yml")
	sawEnv := false
	for i, line := range strings.Split(wf, "\n") {
		if !strings.Contains(line, "github.event.pull_request.title") && !strings.Contains(line, "github.event.pull_request.body") &&
			!strings.Contains(line, "github.head_ref") && !strings.Contains(line, "pull_request.base.ref") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if k, _, ok := strings.Cut(trimmed, ":"); ok && k == strings.ToUpper(k) && !strings.ContainsAny(k, " .${}") {
			sawEnv = true
			continue
		}
		t.Errorf("privacy.yml:%d uses attacker-controlled text outside an env: assignment: %s", i+1, trimmed)
	}
	if !sawEnv {
		t.Error("privacy.yml must pass the PR title and body through env variables")
	}
	for _, want := range []string{"git-gate scan-commits", "git-gate scan-text", "types: [opened, synchronize, reopened, edited]", "tags:", "branches: [main]", "OPSKIT_PRIVATE_TERMS", "refs/remotes/origin/${DEFAULT_BRANCH}..${PUSHED_REF}", `git fetch --force origin "+${PUSHED_REF}:${PUSHED_REF}"`} {
		if !strings.Contains(wf, want) {
			t.Errorf("privacy.yml lacks %q", want)
		}
	}
	if strings.Contains(wf, "base.sha") {
		t.Error("privacy.yml must scan against the fetched current base branch tip, not base.sha")
	}
	if strings.Contains(read("ci.yml"), "git-gate") {
		t.Error("ci.yml must not carry the privacy jobs")
	}
}
