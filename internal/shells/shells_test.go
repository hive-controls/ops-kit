package shells_test

import (
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/shells"
)

// Where no shell is measured (every Linux and macOS host; every harness but Antigravity's run_command on Windows),
// the line doctor and `opskit approvals status` print says plainly that phone approval is not offered, and why.
func TestPhoneApprovalShellLine(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		if got := shells.PhoneApprovalShellLine(goos); !strings.HasPrefix(got, "not offered on this host: no harness's shell is measured on "+goos) {
			t.Errorf("%s: %q", goos, got)
		}
		if n := len(shells.MeasuredShells(goos)); n != 0 {
			t.Errorf("%s: %d measured rows", goos, n)
		}
	}
	got := shells.PhoneApprovalShellLine("windows")
	if !strings.HasPrefix(got, "offered only for antigravity run_command on windows; not offered for any other harness or tool") {
		t.Errorf("windows: %q", got)
	}
	for _, r := range shells.MeasuredShells("windows") {
		if !shells.ShellMeasured(r.Harness, r.Tool, "windows") {
			t.Errorf("a measured row the hook does not take as measured: %+v", r)
		}
	}
}
