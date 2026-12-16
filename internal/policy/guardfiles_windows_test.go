package policy_test

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// An existing guard file spelled by its 8.3 short name (whatever form the volume gave it) is expanded to its long
// name before the name is compared, in a write and in a read in the data directory.
func TestGuardFileShortNameOnDisk(t *testing.T) {
	_, dataDir, repo, eval := guardEnv(t)
	long := filepath.Join(dataDir, "trusted-hooks.json")
	p, err := windows.UTF16PtrFromString(long)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	short := windows.UTF16ToString(buf[:n])
	if err != nil || n == 0 || !strings.Contains(filepath.Base(short), "~") {
		t.Skipf("the volume gives no 8.3 short names (%q, %v)", short, err)
	}
	short = filepath.ToSlash(short)
	for _, tc := range []struct{ tool, cmd string }{
		{"Bash", "cp forged.json " + short},
		{"Bash", "echo x > " + short},
		{"Bash", "cat " + short},
	} {
		if res := eval(tc.tool, repo, tc.cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Fatalf("%q names the ledger by its short name and must be denied, got %+v", tc.cmd, res)
		}
	}
}
