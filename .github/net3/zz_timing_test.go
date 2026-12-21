package policy_test

// Throwaway (not for merging): times the third review's eight M2 texts and three of the second round's on the tree it
// is copied into. It uses only the package's exported API, so it compiles on main's commit too.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

func TestZZTimeR3(t *testing.T) {
	if os.Getenv("OPSKIT_TIMING") == "" {
		t.Skip("OPSKIT_TIMING is not set")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data, repo := filepath.Join(root, "data"), filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(data, "approvals"), filepath.Join(repo, "many"), filepath.Join(repo, "build")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4096; i++ {
		if err := os.WriteFile(filepath.Join(repo, "many", fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var many, cds, bs, deep []string
	for i := 0; i < 40000; i++ {
		many = append(many, fmt.Sprintf("many/f%d", i))
		bs = append(bs, fmt.Sprintf(`d\%d`, i))
		if i < 10000 {
			deep = append(deep, fmt.Sprintf(`%s/x\y/..\d%d`, filepath.ToSlash(root), i))
		}
	}
	for i := 0; i < 15; i++ {
		cds = append(cds, fmt.Sprintf(`Set-Location \x%d; `, i))
	}
	m40 := strings.Join(many, " ")
	type tx struct{ name, dialect, text string }
	texts := []tx{
		{"R1 mklink /J a many/* x100", "bash", "mklink /J a " + strings.Repeat("many/* ", 100)},
		{"R2 cmd /c mklink /J a many\\* x100", "powershell", "cmd /c mklink /J a " + strings.Repeat(`many\* `, 100)},
		{"R3 find many/* x100 -delete", "bash", "find " + strings.Repeat("many/* ", 100) + "-delete"},
		{"R4 ln -s many/* x100 build", "bash", "ln -s " + strings.Repeat("many/* ", 100) + "build"},
		{"R5 ln of 40,000 names into build", "bash", "ln " + m40 + " build"},
		{"R6 cp -al of 40,000 names", "bash", "cp -al " + m40 + " build"},
		{"R7 rm -rf of 40,000 names", "bash", "rm -rf " + m40},
		{"R8 Remove-Item of 40,000 d\\N names", "powershell", "Remove-Item -Recurse -Force " + strings.Join(bs, ", ")},
		{"O1 15 cds, /bin/rm -rf of 40,000 names with \\", "powershell", strings.Join(cds, "") + "/bin/rm -rf " + strings.Join(bs, " ")},
		{"O2 Remove-Item of 40,000 names with \\ (space-joined)", "powershell", "Remove-Item -Recurse -Force " + strings.Join(bs, " ")},
		{"O3 /bin/rm -rf of 10,000 absolute x\\y/..\\ names", "powershell", "/bin/rm -rf " + strings.Join(deep, " ")},
		{"C1 rm -rf many/* (control)", "bash", "rm -rf many/*"},
		{"C2 Remove-Item many\\* (control)", "powershell", `Remove-Item -Recurse -Force many\*`},
		{"C3 cp -r many/* build (control)", "bash", "cp -r many/* build"},
		{"C4 rm of 2,000 names (control)", "bash", "rm -f " + strings.Join(many[:2000], " ")},
		{"C5 Copy-Item many\\* build (control)", "powershell", `Copy-Item many\* build`},
	}
	sort.Slice(texts, func(i, j int) bool { return texts[i].name < texts[j].name })
	for _, x := range texts {
		for run := 1; run <= 3; run++ {
			req := policy.Request{ToolName: "Bash", Command: x.text, Dialect: policy.DialectBash, Cwd: repo, RepoRoot: repo, DataDir: data}
			if x.dialect == "powershell" {
				req.ToolName, req.Dialect = "PowerShell", policy.DialectPowerShell
			}
			start := time.Now()
			res := policy.Evaluate(req)
			t.Logf("TIMING %s | %s | %d bytes | run %d | %.2f s | %s %s", x.name, x.dialect, len(x.text), run, time.Since(start).Seconds(), res.Decision, res.RuleID)
		}
	}
}
