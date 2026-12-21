package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/envclean"
)

// snapshot is every file under dir with the SHA-256 of its bytes.
func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out = append(out, rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// Ruling 9: with no trust file the daemon's phone-approval pass reads one name and writes nothing, whatever lies in
// the approvals folder; with a trust file that is not armed (the shipped switch is off) it writes nothing either.
func TestApprovalsPassWritesNothingUnlessArmed(t *testing.T) {
	data, home := t.TempDir(), t.TempDir()
	inbox := approvals.InboxDir(data)
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, "0123456789abcdef0123456789abcdef.json"), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	derived := 0
	client := cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1", IngestURL: "http://127.0.0.1:1", MachineID: "m-1", DataDir: data, TestMode: true})
	d, err := New(Options{DataDir: data, HomeDir: home, MachineID: "m-1", Cockpit: client, DisableWakeHub: true, UpdateCheckDisabled: true,
		ApprovalsDerive: func(approvals.CommandInput) (approvals.Derived, error) { derived++; return approvals.Derived{}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, data)
	d.RunApprovalsPass(context.Background())
	if after := snapshot(t, data); !equal(before, after) || derived != 0 {
		t.Fatalf("no trust file: the pass changed the data directory\nbefore %v\nafter  %v", before, after)
	}
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", d.now()); err != nil {
		t.Fatal(err)
	}
	before = snapshot(t, data)
	d.RunApprovalsPass(context.Background())
	if after := snapshot(t, data); !equal(before, after) || derived != 0 {
		t.Fatalf("a trust file, switch off: the pass changed the data directory\nbefore %v\nafter  %v", before, after)
	}
	if st, _ := approvals.StateOf(approvals.LoadTrust(data)); st == approvals.StateArmed {
		t.Fatal("the shipped switch is on")
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The mark of O4 is set by `opskit daemon run` in its own environment, so every launcher passes it on: the exec
// and hermes runners inherit the environment whole, and the t3 launcher's clean environment (envclean) keeps it on
// every operating system.
func TestDaemonSessionMarkSurvivesTheCleanEnvironment(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		kept := false
		for _, kv := range envclean.SanitizeForOS(goos, []string{approvals.DaemonSessionEnv + "=1", "OPSKIT_COCKPIT_READ_TOKEN=x"}, []string{"CLAUDE_SESSION_ID"}) {
			kept = kept || kv == approvals.DaemonSessionEnv+"=1"
		}
		if !kept {
			t.Fatalf("%s: the clean environment drops the daemon-session mark", goos)
		}
	}
}
