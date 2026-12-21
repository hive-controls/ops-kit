package policy_test

// Throwaway (do not merge): counts, per group of net texts, main's answer against the branch's answer.

import (
	"os"
	"strings"
	"testing"
)

func TestZZCountNewRows(t *testing.T) {
	if os.Getenv("OPSKIT_COUNT") == "" {
		t.Skip("set OPSKIT_COUNT")
	}
	f, err := os.Open(netFile())
	if err != nil {
		t.Fatal(err)
	}
	_, rows, err := readNet(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	root := netLayout(t)
	type k struct{ group, mode, was, now string }
	n := map[k]int{}
	group := func(s string) string {
		low := strings.ToLower(s)
		isLink := strings.Contains(low, "ln ") || strings.Contains(low, "link ") || strings.Contains(low, "cp -") ||
			strings.Contains(low, "mklink") || strings.Contains(low, "fsutil") || strings.Contains(low, "itemtype")
		switch {
		case !isLink && !strings.Contains(low, ".opsk"):
			return ""
		case strings.Contains(low, ".opsk") && !strings.Contains(low, "override-remote"):
			return "overrides folder"
		case strings.Contains(s, "approvals") && !strings.Contains(s, "approvals-trust"):
			return "links: approvals folder"
		case strings.Contains(s, "approvals-trust") || strings.Contains(s, "override-remote"):
			return "links: trust file or token"
		case strings.Contains(s, "repo/src") || strings.Contains(s, `repo\src`) || strings.Contains(s, "src/main.go") || strings.Contains(s, `src\main.go`):
			return "links: repository (control)"
		}
		return ""
	}
	for _, r := range rows {
		g := group(r.Text)
		if g == "" {
			continue
		}
		for i, m := range netModes[:2] {
			now := netRead(m, r.Text, root)
			n[k{g, m, r.Results[i].Decision, now.Decision}]++
			if strings.HasPrefix(g, "links: repository") && r.Results[i].Decision == "allow" && now.Decision != "allow" {
				t.Logf("NEWDENY-CONTROL %s | %s | %s", m, r.Text, now.Rule)
			}
			if (g == "links: approvals folder" || g == "links: trust file or token") && now.Decision == "allow" && (m == "powershell" || !strings.Contains(r.Text, `\`)) {
				t.Logf("STILL-ALLOWED %s | %s | %s", g, m, r.Text)
			}
		}
	}
	for key, c := range n {
		t.Logf("COUNT %s | %s | main %s | now %s | %d", key.group, key.mode, key.was, key.now, c)
	}
}
