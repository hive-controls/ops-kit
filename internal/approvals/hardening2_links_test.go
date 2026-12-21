package approvals

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// K3: a symbolic link planted at the daemon's report, the limits file, a record and the remote token is never
// written through. The report's write replaces the name; the limits file and the record are refused by their
// readers before any write; the token's write is refused. The file the link points at is unchanged in every case.
// It runs wherever the test can make a symbolic link (POSIX; Windows with the privilege or developer mode) and is
// skipped elsewhere.
func TestSymlinksAtFixedNamesAreNotWrittenThrough(t *testing.T) {
	dir := armedDir(t)
	victimDir := t.TempDir()
	victim := func(name string, body []byte) string {
		t.Helper()
		p := filepath.Join(victimDir, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	probe := filepath.Join(victimDir, "probe")
	if err := os.Symlink(victimDir, probe); err != nil {
		t.Skipf("this machine does not let the test make a symbolic link: %v", err)
	}
	_ = os.Remove(probe)
	symlink := func(target, at string) {
		t.Helper()
		_ = os.Remove(at)
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(p string, want []byte) {
		t.Helper()
		if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: the link's target changed: %q %v", filepath.Base(p), got, err)
		}
	}

	// The daemon's report.
	body := []byte("victim state")
	v := victim("state", body)
	if err := ensureDir(dir, Dir(dir)); err != nil {
		t.Fatal(err)
	}
	symlink(v, MachineStatePath(dir))
	if err := UpdateMachineState(dir, testNow, func(ms *MachineState) { ms.PulledAt = "x" }); err == nil {
		if info, lerr := os.Lstat(MachineStatePath(dir)); lerr != nil || info.Mode()&os.ModeSymlink != 0 {
			t.Errorf("the report's name is still a link after a write: %v %v", info, lerr)
		}
	}
	unchanged(v, body)

	// A record: the link's target holds the record's own bytes, so a reader that followed it would read a record.
	rec := recordFixture(t, dir)
	recPath := filepath.Join(RequestsDir(dir), rec.RequestID+".json")
	recBytes, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	v = victim("record", recBytes)
	symlink(v, recPath)
	if _, err := Transition(dir, rec.RequestID, StatePending, StateApproved, testNow, nil); err == nil {
		t.Error("a record that is a link was moved")
	}
	unchanged(v, recBytes)

	// The limits file: the link's target holds a usable limits file.
	limBytes, err := os.ReadFile(LimitsPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	v = victim("limits", limBytes)
	symlink(v, LimitsPath(dir))
	if why := LimitsProblem(dir, testNow); why == "" {
		t.Error("a limits file that is a link was taken as usable")
	}
	in := armedInput()
	in.Command = "git push --force origin other"
	if o := Offer(dir, in); o.Offered {
		t.Errorf("offered with a limits file that is a link: %+v", o)
	}
	if _, err := EnsureLimits(dir, testNow); err == nil {
		t.Error("switching on replaced a limits file that is a link without a word")
	}
	unchanged(v, limBytes)

	// The remote token.
	over := filepath.Join(t.TempDir(), ".opskit")
	if err := os.MkdirAll(over, 0o700); err != nil {
		t.Fatal(err)
	}
	tokBody := []byte("victim token")
	v = victim("token", tokBody)
	symlink(v, RemoteTokenPath(over, rec.RequestID))
	if err := WriteRemoteToken(over, rec.Request, testNow.Add(time.Minute), testNow); err == nil {
		t.Error("a token written over a link at its name")
	}
	unchanged(v, tokBody)
}
