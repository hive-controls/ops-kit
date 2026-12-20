package enroll

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
)

var exampleLink = CockpitLink{
	URL:             "https://cockpit.example",
	MachineID:       "workstation",
	MachineTokenRef: "env.COCKPIT_MACHINE_TOKEN",
}

func TestPatchCockpitLinkTable(t *testing.T) {
	withRead := exampleLink
	withRead.ReadTokenRef = "credman:cockpit-read"
	cases := []struct {
		name string
		src  string
		link *CockpitLink
		// want: substrings the output must hold; gone: substrings it must not.
		want    []string
		gone    []string
		changes int
	}{
		{
			name:    "empty file gets version 1",
			src:     "",
			link:    &exampleLink,
			want:    []string{"version: 1", "cockpit_url: https://cockpit.example", "machine_id: workstation", "ingest_token_ref: env.COCKPIT_MACHINE_TOKEN"},
			changes: 3,
		},
		{
			name:    "comment-only file keeps its comments and gets version 1",
			src:     "# machine settings\n",
			link:    &exampleLink,
			want:    []string{"# machine settings", "version: 1", "cockpit_url: https://cockpit.example"},
			changes: 3,
		},
		{
			name: "file without a cockpit block keeps comments and foreign keys",
			src:  "# top comment\nversion: 1\ndefault_profile: team # the team profile\npacks:\n  - core\n",
			link: &exampleLink,
			want: []string{"# top comment", "default_profile: team # the team profile", "- core", "cockpit_url: https://cockpit.example",
				"machine_id: workstation"},
			changes: 3,
		},
		{
			name: "existing block with other keys keeps them",
			src:  "version: 1\ncockpit:\n  # shown on the board\n  label: desk\n  repos:\n    ops-kit: hive-controls/ops-kit\n  machine_id: old-id\n",
			link: &withRead,
			want: []string{"# shown on the board", "label: desk", "ops-kit: hive-controls/ops-kit", "machine_id: workstation",
				"read_token_ref: credman:cockpit-read"},
			gone:    []string{"old-id"},
			changes: 4,
		},
		{
			name: "split addresses are removed because they override cockpit_url",
			src:  "version: 1\ncockpit:\n  api_url: https://old.example\n  ingest_url: https://old.example\n  stream_url: https://old.example/v1/fleet-events/stream\n",
			link: &exampleLink,
			want: []string{"cockpit_url: https://cockpit.example"},
			gone: []string{"old.example"},
			// cockpit_url, three removals, machine_id, ingest_token_ref
			changes: 6,
		},
		{
			name:    "an omitted read reference leaves the existing one",
			src:     "version: 1\ncockpit:\n  read_token_ref: env.COCKPIT_READ_TOKEN\n",
			link:    &exampleLink,
			want:    []string{"read_token_ref: env.COCKPIT_READ_TOKEN"},
			changes: 3,
		},
		{
			name:    "disconnect removes the owned keys and keeps the rest",
			src:     "version: 1\n# where the fleet lives\ncockpit_url: https://cockpit.example\ncockpit:\n  label: desk\n  machine_id: workstation\n  ingest_token_ref: env.COCKPIT_MACHINE_TOKEN\n  read_token_ref: env.COCKPIT_READ_TOKEN\ndefault_profile: solo\n",
			link:    nil,
			want:    []string{"label: desk", "default_profile: solo"},
			gone:    []string{"cockpit_url", "machine_id", "ingest_token_ref", "read_token_ref"},
			changes: 4,
		},
		{
			name:    "disconnect removes a block left empty",
			src:     "version: 1\ncockpit_url: https://cockpit.example\ncockpit:\n  machine_id: workstation\n",
			link:    nil,
			want:    []string{"version: 1"},
			gone:    []string{"cockpit"},
			changes: 2,
		},
		{
			name:    "disconnect of a profile with no Cockpit changes nothing",
			src:     "version: 1\n# nothing here\n",
			link:    nil,
			changes: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, changes, err := PatchCockpitLink([]byte(tc.src), tc.link)
			if err != nil {
				t.Fatalf("PatchCockpitLink: %v", err)
			}
			if len(changes) != tc.changes {
				t.Fatalf("changes = %d %+v, want %d\n%s", len(changes), changes, tc.changes, out)
			}
			if tc.changes == 0 && string(out) != tc.src {
				t.Fatalf("no change, but the bytes differ:\n%q\nwant\n%q", out, tc.src)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, g := range tc.gone {
				if strings.Contains(string(out), g) {
					t.Errorf("output still holds %q:\n%s", g, out)
				}
			}
			if _, err := formats.LoadProfileYAML(out); err != nil {
				t.Fatalf("output is not a valid profile: %v\n%s", err, out)
			}
			// Idempotent: a second run with the same values changes nothing.
			again, changes2, err := PatchCockpitLink(out, tc.link)
			if err != nil || len(changes2) != 0 || !bytes.Equal(again, out) {
				t.Fatalf("second run: err=%v changes=%+v same=%v", err, changes2, bytes.Equal(again, out))
			}
		})
	}
}

func TestPatchCockpitLinkKeepsCRLF(t *testing.T) {
	src := "# settings\r\nversion: 1\r\ndefault_profile: team\r\n"
	out, changes, err := PatchCockpitLink([]byte(src), &exampleLink)
	if err != nil || len(changes) != 3 {
		t.Fatalf("err=%v changes=%+v", err, changes)
	}
	if strings.Count(string(out), "\n") != strings.Count(string(out), "\r\n") {
		t.Fatalf("a line ending lost its CR:\n%q", out)
	}
	if !strings.Contains(string(out), "# settings\r\n") || !strings.Contains(string(out), "cockpit_url: https://cockpit.example\r\n") {
		t.Fatalf("unexpected output:\n%q", out)
	}
	again, changes2, err := PatchCockpitLink(out, &exampleLink)
	if err != nil || len(changes2) != 0 || !bytes.Equal(again, out) {
		t.Fatalf("second run on the CRLF file: err=%v changes=%+v", err, changes2)
	}
}

func TestPatchCockpitLinkRefusesInvalidProfile(t *testing.T) {
	if _, _, err := PatchCockpitLink([]byte("version: 1\nunknown_key: x\n"), &exampleLink); err == nil {
		t.Fatal("an invalid profile.yaml was edited")
	}
	bad := exampleLink
	bad.MachineTokenRef = "0123456789abcdef0123456789abcdef"
	if _, _, err := PatchCockpitLink(nil, &bad); err == nil {
		t.Fatal("a value that is not a secret reference passed the schema")
	}
}

func TestSetCockpitLinkWritesSafely(t *testing.T) {
	svc := NewProfileService(testResolver(t))
	profilePath, _ := svc.resolver.ProfilePath()
	dataDir, _ := svc.resolver.DataDir()

	// Dry run on a missing profile: nothing is written.
	if _, changes, err := svc.SetCockpitLink(&exampleLink, true); err != nil || len(changes) != 3 {
		t.Fatalf("dry run: err=%v changes=%+v", err, changes)
	}
	if _, err := os.Stat(profilePath); !os.IsNotExist(err) {
		t.Fatalf("dry run wrote %s (err=%v)", profilePath, err)
	}

	// Connect creates the profile, private to the owner.
	if _, changes, err := svc.SetCockpitLink(&exampleLink, false); err != nil || len(changes) != 3 {
		t.Fatalf("connect: err=%v changes=%+v", err, changes)
	}
	info, err := os.Stat(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("new profile.yaml mode = %o, want 600", info.Mode().Perm())
	}
	first, _ := os.ReadFile(profilePath)

	// The same values again: no change, no write, no backup.
	if _, changes, err := svc.SetCockpitLink(&exampleLink, false); err != nil || len(changes) != 0 {
		t.Fatalf("second connect: err=%v changes=%+v", err, changes)
	}
	if entries, _ := os.ReadDir(filepath.Join(dataDir, "backups")); len(entries) != 0 {
		t.Fatalf("an unchanged connect made %d backups", len(entries))
	}

	// Disconnect writes through the backup path: the old file is kept.
	if _, changes, err := svc.SetCockpitLink(nil, false); err != nil || len(changes) != 3 {
		t.Fatalf("disconnect: err=%v changes=%+v", err, changes)
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "backups"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("backups after disconnect: %d entries, err=%v", len(entries), err)
	}
	backup, _ := os.ReadFile(filepath.Join(dataDir, "backups", entries[0].Name()))
	if !bytes.Equal(backup, first) {
		t.Fatalf("the backup is not the file before disconnect:\n%s", backup)
	}
	after, _ := os.ReadFile(profilePath)
	if strings.Contains(string(after), "cockpit") {
		t.Fatalf("disconnect left Cockpit keys:\n%s", after)
	}
}

// TestWriteCockpitProfileRefusesAStaleSnapshot: an edit made to profile.yaml
// after connect read it is not overwritten, and a profile.yaml that appeared
// after connect saw none is not replaced.
func TestWriteCockpitProfileRefusesAStaleSnapshot(t *testing.T) {
	svc := NewProfileService(testResolver(t))
	profilePath, _ := svc.resolver.ProfilePath()

	// A new file: the snapshot saw none, then someone else wrote one.
	missing, err := ReadCockpitProfile(profilePath)
	if err != nil || missing.Exists {
		t.Fatalf("snapshot of a missing file: %+v, %v", missing, err)
	}
	patched, _, err := PatchCockpitLink(nil, &exampleLink)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o700); err != nil {
		t.Fatal(err)
	}
	const theirs = "version: 1\ndefault_profile: team\n"
	if err := os.WriteFile(profilePath, []byte(theirs), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.writeCockpitProfile(profilePath, missing, patched); !errors.Is(err, atomicfile.ErrConcurrentModification) {
		t.Fatalf("write over a file that appeared: err = %v, want ErrConcurrentModification", err)
	}
	if got, _ := os.ReadFile(profilePath); string(got) != theirs {
		t.Fatalf("the file that appeared was replaced:\n%s", got)
	}

	// An existing file: the snapshot is taken, then the file is edited.
	snap, err := ReadCockpitProfile(profilePath)
	if err != nil || !snap.Exists {
		t.Fatalf("snapshot: %+v, %v", snap, err)
	}
	patched, _, err = PatchCockpitLink(snap.Bytes, &exampleLink)
	if err != nil {
		t.Fatal(err)
	}
	const edited = "version: 1\ndefault_profile: solo\n"
	if err := os.WriteFile(profilePath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.writeCockpitProfile(profilePath, snap, patched); !errors.Is(err, atomicfile.ErrConcurrentModification) {
		t.Fatalf("write with a stale snapshot: err = %v, want ErrConcurrentModification", err)
	}
	if got, _ := os.ReadFile(profilePath); string(got) != edited {
		t.Fatalf("the edit made meanwhile was lost:\n%s", got)
	}
}

// TestPatchCockpitLinkNamesARemovedComment: a removed key that carries a
// comment says so; one without a comment does not.
func TestPatchCockpitLinkNamesARemovedComment(t *testing.T) {
	src := []byte("version: 1\ncockpit:\n  # the old API server\n  api_url: https://old.example\n  ingest_url: https://old-ingest.example\n  stream_url: https://old-stream.example # old stream\n")
	out, changes, err := PatchCockpitLink(src, &exampleLink)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"cockpit.api_url": true, "cockpit.ingest_url": false, "cockpit.stream_url": true}
	seen := 0
	for _, c := range changes {
		if w, ok := want[c.Key]; ok {
			seen++
			if c.Comment != w {
				t.Errorf("%s: Comment = %v, want %v", c.Key, c.Comment, w)
			}
		}
	}
	if seen != len(want) {
		t.Fatalf("changes = %+v", changes)
	}
	if strings.Contains(string(out), "old API server") || strings.Contains(string(out), "old stream") {
		t.Fatalf("a removed key's comment is still in the file, so the change list should not say it goes:\n%s", out)
	}
}
