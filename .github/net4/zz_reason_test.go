package policy_test

// Throwaway (not for merging): for each "mode id" line of $ZZ_IDS, reads that net text with the code of this tree and
// prints its decision, rule and reason, and whether the reason is the count's or the clock's.

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

func TestZZReason(t *testing.T) {
	ids := os.Getenv("ZZ_IDS")
	if ids == "" {
		t.Skip("ZZ_IDS")
	}
	texts := map[string]string{}
	for _, s := range netTexts(t) {
		texts[netTextID(s)] = s
	}
	f, err := os.Open(ids)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root := netLayout(t)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		mode, id, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		text, ok := texts[id]
		if !ok {
			t.Errorf("no text %s", id)
			continue
		}
		filled := netFill(text, root)
		repo, data := filepath.Join(root, "repo"), filepath.Join(root, "data")
		req := policy.Request{Cwd: repo, RepoRoot: repo, DataDir: data, Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}},
			LookPath: func(string) (string, error) { return "", os.ErrNotExist }}
		if mode == "bash" {
			req.ToolName, req.Command, req.Dialect = "Bash", filled, policy.DialectBash
		} else {
			req.ToolName, req.Command, req.Dialect = "PowerShell", filled, policy.DialectPowerShell
		}
		res := policy.Decide(req).Commit()
		why := "other"
		switch {
		case strings.Contains(res.Reason, "too large"):
			why = "count"
		case strings.Contains(res.Reason, "took too long"):
			why = "time"
		}
		t.Logf("ZZ %s %s %s %s %s", mode, id, res.Decision, res.RuleID, why)
	}
}
