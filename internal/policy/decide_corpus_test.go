package policy_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// TestDecideCorpus writes the verdict of every string literal of the policy and hookrt tests, read as a bash
// command, as a PowerShell command and as a write tool's path, to the file OPSKIT_DECIDE_CORPUS_OUT names; without
// it the test does nothing. It is the differential a change to the floor is checked with: run it on main and on the
// change, with the same corpus, and compare the two files line by line. Every difference must be one the change
// means. OPSKIT_DECIDE_CORPUS_IN, when set, names a file of JSON strings to read instead of this checkout's tests, so
// that both runs read the same texts.
//
// The verdicts are not kept as a frozen file: they depend on the operating system and on the folders of the
// machine (system folders, links, short names), and the floor is tested on three systems.
func TestDecideCorpus(t *testing.T) {
	out := os.Getenv("OPSKIT_DECIDE_CORPUS_OUT")
	if out == "" {
		t.Skip("set OPSKIT_DECIDE_CORPUS_OUT to write the verdicts")
	}
	texts := corpusTexts(t)
	root := t.TempDir()
	repo, data := filepath.Join(root, "repo"), filepath.Join(root, "data")
	for _, d := range []string{filepath.Join(data, policy.ApprovalsDirName, "inbox"), filepath.Join(repo, "build"), filepath.Join(repo, "src"), filepath.Join(repo, "data"), filepath.Join(repo, "testdata")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"trusted-hooks.json", "daemon.token", "approvals-trust.json"} {
		if err := os.WriteFile(filepath.Join(data, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	enc := json.NewEncoder(w)
	norm := strings.NewReplacer(strings.ReplaceAll(root, `\`, `\\`), "<ROOT>", root, "<ROOT>", filepath.ToSlash(root), "<ROOT>")
	for _, text := range texts {
		for _, mode := range []string{"bash", "powershell", "write"} {
			req := policy.Request{Cwd: repo, RepoRoot: repo, DataDir: data, Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}}}
			switch mode {
			case "bash":
				req.ToolName, req.Command, req.Dialect = "Bash", text, policy.DialectBash
			case "powershell":
				req.ToolName, req.Command, req.Dialect = "PowerShell", text, policy.DialectPowerShell
			default:
				req.ToolName, req.Paths = "Write", []string{text}
			}
			res := policy.Evaluate(req)
			if err := enc.Encode([]any{mode, text, res.Decision, res.RuleID, res.ActionKey, res.Overridable, norm.Replace(res.Reason)}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// corpusTexts is every string literal of the policy and hookrt test files, once each, sorted, or the texts of
// OPSKIT_DECIDE_CORPUS_IN.
func corpusTexts(t *testing.T) []string {
	t.Helper()
	if in := os.Getenv("OPSKIT_DECIDE_CORPUS_IN"); in != "" {
		b, err := os.ReadFile(in)
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var s string
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				t.Fatal(err)
			}
			texts = append(texts, s)
		}
		return texts
	}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range []string{".", filepath.Join("..", "hookrt")} {
		files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, err := strconv.Unquote(lit.Value); err == nil && s != "" && len(s) <= 4096 {
						seen[s] = true
					}
				}
				return true
			})
		}
	}
	texts := make([]string, 0, len(seen))
	for s := range seen {
		texts = append(texts, s)
	}
	sort.Strings(texts)
	return texts
}
