package denylist

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// TestScanFilesPassesOverOnlyAFileThatIsGone is the regression for a false failed check: a file
// listed for the scan and deleted before its read (an editor's or a build's temporary file) made
// the whole scan fail. The listing here names a file that is not there, so no real delete has to
// race the scan. A path that exists but cannot be read as a file must still fail the scan.
func TestScanFilesPassesOverOnlyAFileThatIsGone(t *testing.T) {
	root := t.TempDir()
	clean := filepath.Join(root, "clean.txt")
	if err := os.WriteFile(clean, []byte("nothing private here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(root, "planted.txt")
	if err := os.WriteFile(planted, []byte("host 192.168.4.20\n"), 0o644); err != nil { // export-denylist: ok
		t.Fatal(err)
	}

	scan, err := scanFiles(root, []string{clean, filepath.Join(root, "gone.txt"), planted}, Options{})
	if err != nil {
		t.Fatalf("a listed file that is gone failed the scan: %v", err)
	}
	if !slices.Equal(scan.Gone, []string{"gone.txt"}) {
		t.Fatalf("Gone = %q, want [gone.txt]", scan.Gone)
	}
	if len(scan.Findings) != 1 || scan.Findings[0].File != "planted.txt" {
		t.Fatalf("files after the gone one were not scanned: %+v", scan.Findings)
	}

	dir := filepath.Join(root, "sub")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scanFiles(root, []string{dir}, Options{}); err == nil {
		t.Fatal("a listed path that exists but cannot be read passed the scan; only a gone file may be passed over")
	}
}

// TestScanGitRepoReportsATrackedFileGoneFromTheWorkingTree pins what the scan does with content
// that sits in the index while its working file is deleted: it scans the working tree only, so
// the file is not scanned, and it says so in Gone instead of passing it over in silence.
func TestScanGitRepoReportsATrackedFileGoneFromTheWorkingTree(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(root, "kept.txt"), []byte("nothing private here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(root, "staged.txt")
	if err := os.WriteFile(staged, []byte("host 192.168.4.20\n"), 0o644); err != nil { // export-denylist: ok
		t.Fatal(err)
	}
	git("add", "kept.txt", "staged.txt")
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}

	scan, err := ScanGitRepo(root, Options{})
	if err != nil {
		t.Fatalf("ScanGitRepo: %v", err)
	}
	if !slices.Equal(scan.Gone, []string{"staged.txt"}) {
		t.Fatalf("Gone = %q, want [staged.txt]", scan.Gone)
	}
	if len(scan.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", scan.Findings)
	}
}
