package cockpit_test

// The second hardening of phone approval (the review of PR #42), end to end through the fixture of
// approvals_daemon_e2e_selftest_test.go.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
)

// linkFolderE2E makes at a link to the folder target: a junction on Windows (no privilege needed), a symbolic link
// elsewhere.
func linkFolderE2E(t *testing.T, target, at string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, target).CombinedOutput(); err != nil {
			t.Fatalf("cannot make a junction: %v %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

// copyRecord writes a copy of the record of id (bytes as they are now) under the id to, with a copy of its token
// when it has one: what a writer of the records folder can do. The copy carries id's answer, which was signed for
// id's challenge.
func (f *phoneFixture) copyRecord(recBytes, tokBytes []byte, id, to string) {
	f.t.Helper()
	rec := bytes.ReplaceAll(recBytes, []byte(id), []byte(to))
	if err := os.WriteFile(filepath.Join(approvals.RequestsDir(f.data), to+".json"), rec, 0o600); err != nil {
		f.t.Fatal(err)
	}
	if tokBytes != nil {
		if err := os.WriteFile(f.tokenPath(to), bytes.ReplaceAll(tokBytes, []byte(id), []byte(to)), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
}

// S-3: a copy of the applied record under an id that sorts first, with its own token: the retry is refused (two
// applied records match the call; none is used), nothing is spent, and the audit log says why. With the copy gone,
// the real approval is used once.
func TestPhoneApprovalCopiedRecordStarvesNothingSilently(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	recBytes, err := os.ReadFile(filepath.Join(approvals.RequestsDir(f.data), id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := os.ReadFile(f.tokenPath(id))
	if err != nil {
		t.Fatal(err)
	}
	copyID := strings.Repeat("0", 32)
	f.copyRecord(recBytes, tokBytes, id, copyID)
	if a := f.hook(); a.Decision != "deny" {
		t.Fatalf("the retry beside a copy of its record: %+v", a)
	}
	f.wantState(id, approvals.StateApplied)
	found := false
	for _, ev := range f.audit() {
		if ev.Event == "rejected" && strings.HasPrefix(ev.Reason, "2 applied requests match this call") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit line says why the retry was refused")
	}
	for _, p := range []string{filepath.Join(approvals.RequestsDir(f.data), copyID+".json"), f.tokenPath(copyID)} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if a := f.hook(); a.Decision != "allow" {
		t.Fatalf("the retry once the copy is gone: %+v", a)
	}
	f.wantState(id, approvals.StateConsumed)
}

// S-3, "never two allows": after the approval is used, a copy of its record as it was while applied, under another
// id and with a token, allows nothing: not at once, and not after a daemon pass has repaired the copy's token. The
// copy carries an answer signed for the real request's challenge, which names the real id.
func TestPhoneApprovalCopiedRecordNeverAllowsTwice(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	recBytes, err := os.ReadFile(filepath.Join(approvals.RequestsDir(f.data), id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := os.ReadFile(f.tokenPath(id))
	if err != nil {
		t.Fatal(err)
	}
	if a := f.hook(); a.Decision != "allow" {
		t.Fatalf("the retry: %+v", a)
	}
	f.wantState(id, approvals.StateConsumed)
	for _, copyID := range []string{strings.Repeat("0", 32), strings.Repeat("f", 32)} {
		f.copyRecord(recBytes, tokBytes, id, copyID)
		if a := f.hook(); a.Decision != "deny" {
			t.Fatalf("a second allow from the copy %s: %+v", copyID, a)
		}
		f.pass()
		if a := f.hook(); a.Decision != "deny" {
			t.Fatalf("a second allow from the copy %s after a pass: %+v", copyID, a)
		}
		_ = os.Remove(filepath.Join(approvals.RequestsDir(f.data), copyID+".json"))
		_ = os.Remove(f.tokenPath(copyID))
	}
	f.wantState(id, approvals.StateConsumed)
}

// S-5: with the overrides folder a link, the hook's own state is present-inert at once (it checks the folder it
// reads tokens from), so the refusal offers nothing even before the daemon's next pass.
func TestPhoneApprovalLinkedOverridesFolderOffersNothing(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	if err := os.RemoveAll(f.over); err != nil {
		t.Fatal(err)
	}
	linkFolderE2E(t, t.TempDir(), f.over)
	a := f.hook()
	if a.Decision != "deny" || !strings.Contains(a.Reason, "phone approval: not offered (the overrides folder") {
		t.Fatalf("the hook with a linked overrides folder: %+v", a)
	}
	if entries, _ := os.ReadDir(approvals.InboxDir(f.data)); len(entries) != 0 {
		t.Fatalf("%d requests written with a linked overrides folder", len(entries))
	}
}
