package policy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// reviewEnv is cwdEnv with a .git folder in the repository, so a delete of .git is the destructive-fs refusal it is
// in a real repository.
func reviewEnv(t *testing.T) (root, data, repo string) {
	t.Helper()
	root, data, repo = cwdEnv(t)
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	return root, data, repo
}

type reviewText struct {
	dialect policy.Dialect
	expect  string // deny, tamper (override-tamper), budget (analysis-budget) or allow
	text    string
}

// reviewTexts are the texts of testdata/cwd_review_texts.jsonl, with <ROOT>, <DATA> and the Git Bash spellings
// <MSYSROOT> and <MSYSDATA> filled in. A "bash-windows" row is read on Windows only, where Git Bash runs it.
func reviewTexts(t *testing.T, root, data string) []reviewText {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "cwd_review_texts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	msys := func(p string) string {
		p = filepath.ToSlash(p)
		if len(p) > 1 && p[1] == ':' {
			p = "/" + strings.ToLower(p[:1]) + p[2:]
		}
		return p
	}
	fill := strings.NewReplacer("<ROOT>", filepath.ToSlash(root), "<DATA>", filepath.ToSlash(data), "<MSYSROOT>", msys(root), "<MSYSDATA>", msys(data))
	var out []reviewText
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var row [3]string
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		d := policy.DialectBash
		switch row[0] {
		case "bash-windows":
			if runtime.GOOS != "windows" {
				continue
			}
		case "powershell":
			d = policy.DialectPowerShell
		}
		texts := []string{fill.Replace(row[2])}
		if d == policy.DialectPowerShell {
			texts = psSpellings(texts[0]) // "\" as well as "/", on every system
		}
		for _, text := range texts {
			out = append(out, reviewText{dialect: d, expect: row[1], text: text})
		}
	}
	return out
}

// The texts the independent review found the folder chain judged wrongly, and the steps the chain cannot follow
// for certain, are judged as the shell runs them: a cd inside a compound command, a pipeline, a negated statement or
// a function; a cd the text redefines (a function or an alias named cd, CDPATH, HOME, OLDPWD, PWD); a target not
// spelled out; past the folder cap; the Git Bash spelling of a folder; Set-Location's -StackName; find -delete; a
// git URL rewritten to ext::. The allowed rows pin what is followed exactly (a subshell, a command substitution and
// a background statement leave the shell where it was) and ordinary work.
func TestReviewTextsAreJudgedAsTheShellRunsThem(t *testing.T) {
	root, data, repo := reviewEnv(t)
	for _, c := range reviewTexts(t, root, data) {
		res := cwdDecide(c.dialect, repo, repo, data, c.text)
		ok := false
		switch c.expect {
		case "deny":
			ok = res.Decision == policy.DecisionDeny
		case "tamper":
			ok = res.Decision == policy.DecisionDeny && res.RuleID == "override-tamper"
		case "budget":
			ok = res.Decision == policy.DecisionDeny && res.RuleID == "analysis-budget" && !res.Overridable
		case "allow":
			ok = res.Decision == policy.DecisionAllow
		default:
			t.Fatalf("unknown expectation %q", c.expect)
		}
		if !ok {
			t.Errorf("%s %q: want %s, got %s %s %q (%s)", c.dialect, c.text, c.expect, res.Decision, res.RuleID, res.ActionKey, res.Reason)
		}
	}
}

// Judging a command in each further folder is charged to the analysis budget (ADR-0009 Decision 6): a text that
// multiplies the work by its folders ends as analysis-budget, in about the time the text's own reading takes,
// instead of being read for many times as long and allowed. Without the charge both texts below are allowed (15
// folders times 5,000 names, twice, is 16 million units of work against a budget of 10 million).
func TestFolderWorkIsChargedToTheAnalysisBudget(t *testing.T) {
	_, data, repo := cwdEnv(t)
	names := make([]string, 15000)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	var bashCds, psCds strings.Builder
	for i := 1; i <= 15; i++ {
		fmt.Fprintf(&bashCds, "cd /x%d; ", i)
		fmt.Fprintf(&psCds, "Set-Location /x%d; ", i)
	}
	for _, c := range []struct {
		d    policy.Dialect
		text string
	}{
		{policy.DialectBash, bashCds.String() + "rm -rf " + strings.Join(names, " ")},
		{policy.DialectPowerShell, psCds.String() + "Remove-Item -Recurse -Force " + strings.Join(names, ",")},
	} {
		tool := "Bash"
		if c.d == policy.DialectPowerShell {
			tool = "PowerShell"
		}
		req := policy.Request{ToolName: tool, Command: c.text, Dialect: c.d, Cwd: repo, RepoRoot: repo, DataDir: data, Policy: formats.PolicyConfig{}}
		t0 := time.Now()
		policy.DecideWithoutCwdTrackingForTest(req)
		own := time.Since(t0)
		t0 = time.Now()
		res := policy.Evaluate(req)
		all := time.Since(t0)
		if res.Decision != policy.DecisionDeny || res.RuleID != "analysis-budget" {
			t.Errorf("%s: want analysis-budget, got %s %s (%s)", c.d, res.Decision, res.RuleID, res.Reason)
		}
		t.Logf("%s: %v with folders followed, %v without", c.d, all.Round(time.Millisecond), own.Round(time.Millisecond))
		// Measured on a desktop: with the charge about 1.4 times the text's own reading (1.3 s against 1.0 s; 4.7 s
		// against 3.0 s with -race), without it about 4.5 times (4.5 s against 1.0 s; 18 s against 3.1 s with -race).
		// The bound sits between, with room for a loaded runner.
		if bound := 5*own/2 + time.Second; all > bound {
			t.Errorf("%s: took %v with folders followed, %v without; want at most %v", c.d, all, own, bound)
		}
	}
}
