package policy_test

// Throwaway (not for merging): times large PowerShell texts with many "\" on the tree it is copied into. It uses only
// the package's exported API, so it compiles on main's commit too.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

func TestZZTimeBackslashTexts(t *testing.T) {
	if os.Getenv("OPSKIT_TIMING") == "" {
		t.Skip("OPSKIT_TIMING is not set")
	}
	root := t.TempDir()
	data, repo := filepath.Join(root, "data"), filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(data, "approvals"), repo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var cds, names, deep []string
	for i := 0; i < 15; i++ {
		cds = append(cds, fmt.Sprintf(`Set-Location \x%d; `, i))
	}
	for i := 0; i < 40000; i++ {
		names = append(names, fmt.Sprintf(`d\%d`, i))
		if i < 10000 {
			deep = append(deep, fmt.Sprintf(`%s/x\y/..\d%d`, filepath.ToSlash(root), i))
		}
	}
	texts := map[string]string{
		"15 cds, /bin/rm -rf of 40,000 names with \\":    strings.Join(cds, "") + "/bin/rm -rf " + strings.Join(names, " "),
		"Remove-Item of 40,000 names with \\":            "Remove-Item -Recurse -Force " + strings.Join(names, ", "),
		"/bin/rm -rf of 10,000 absolute x\\y/..\\ names": "/bin/rm -rf " + strings.Join(deep, " "),
	}
	for name, text := range texts {
		for run := 1; run <= 3; run++ {
			start := time.Now()
			res := policy.Evaluate(policy.Request{ToolName: "PowerShell", Command: text, Dialect: policy.DialectPowerShell, Cwd: repo, RepoRoot: repo, DataDir: data})
			t.Logf("TIMING %s | %d bytes | run %d | %.2f s | %s %s", name, len(text), run, time.Since(start).Seconds(), res.Decision, res.RuleID)
		}
	}
}
