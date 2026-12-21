package policy_test

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// TestZZR3Count lists every net row main allowed that the code now refuses, with the rule, to $ZZ_OUT.
func TestZZR3Count(t *testing.T) {
	out := os.Getenv("ZZ_OUT")
	if out == "" {
		t.Skip("ZZ_OUT")
	}
	f, _ := os.Open(netFile())
	_, rows, err := readNet(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	root := netLayout(t)
	var lines []string
	for _, r := range rows {
		for i, m := range netModes {
			if r.Results[i].Decision == "deny" {
				continue
			}
			now := netRead(m, r.Text, root)
			if now.Decision == "deny" {
				txt := strings.ReplaceAll(r.Text, "\n", `\n`)
				if len(txt) > 160 {
					txt = txt[:160] + "..."
				}
				lines = append(lines, fmt.Sprintf("%s\t%s\t%s\t%s", netTextID(r.Text), m, now.Rule, txt))
			}
		}
	}
	sort.Strings(lines)
	if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rows newly refused", len(lines))
}
