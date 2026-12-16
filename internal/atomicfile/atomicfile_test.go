package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWriteAtomicAndCAS(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.json")

	if err := WriteAtomic(target, []byte("{\"a\":1}\n"), 0o600, WriteOptions{CheckCAS: true}); err != nil {
		t.Fatalf("initial WriteAtomic: %v", err)
	}

	snap, err := ReadSnapshot(target)
	if err != nil || !snap.Exists {
		t.Fatalf("ReadSnapshot: exists=%v err=%v", snap.Exists, err)
	}

	if err := os.WriteFile(target, []byte("{\"a\":2}\n"), 0o600); err != nil {
		t.Fatalf("external edit: %v", err)
	}

	err = WriteAtomic(target, []byte("{\"a\":3}\n"), 0o600, WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
	})
	if !errors.Is(err, ErrConcurrentModification) {
		t.Fatalf("expected ErrConcurrentModification, got %v", err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != "{\"a\":2}\n" {
		t.Fatalf("target modified despite CAS mismatch: %q", string(got))
	}
}

func TestWriteAtomicSameSecondBackupsUnique(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(target, []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	fixed := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	snap1, _ := ReadSnapshot(target)
	if err := WriteAtomic(target, []byte("v2\n"), 0o644, WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap1.SHA256,
		Backup:         true,
		Now:            func() time.Time { return fixed },
	}); err != nil {
		t.Fatalf("WriteAtomic 1: %v", err)
	}

	snap2, _ := ReadSnapshot(target)
	if err := WriteAtomic(target, []byte("v3\n"), 0o644, WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap2.SHA256,
		Backup:         true,
		Now:            func() time.Time { return fixed },
	}); err != nil {
		t.Fatalf("WriteAtomic 2: %v", err)
	}

	bak1 := target + ".bak-20261201T120000Z"
	bak2 := target + ".bak-20261201T120000Z.1"
	d1, err := os.ReadFile(bak1)
	if err != nil || string(d1) != "v1\n" {
		t.Fatalf("backup 1 = (%q, %v), want v1", string(d1), err)
	}
	d2, err := os.ReadFile(bak2)
	if err != nil || string(d2) != "v2\n" {
		t.Fatalf("backup 2 = (%q, %v), want v2", string(d2), err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(bak1)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
	}
}

func TestRemoveAtomicCASAndBackup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "stale.md")
	if err := os.WriteFile(target, []byte("old-rule\n"), 0o644); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	snap, _ := ReadSnapshot(target)

	// Negative control: CAS mismatch refuses delete.
	err := RemoveAtomic(target, WriteOptions{CheckCAS: true, ExpectedSHA256: "deadbeef"})
	if !errors.Is(err, ErrConcurrentModification) {
		t.Fatalf("expected ErrConcurrentModification on stale RemoveAtomic, got %v", err)
	}
	if _, statErr := os.Stat(target); statErr != nil {
		t.Fatalf("target deleted despite CAS failure: %v", statErr)
	}

	// Happy path: removes file and writes 0600 backup.
	fixed := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	if err := RemoveAtomic(target, WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         true,
		Now:            func() time.Time { return fixed },
	}); err != nil {
		t.Fatalf("RemoveAtomic happy path: %v", err)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("expected target removed, stat err=%v", statErr)
	}
	bakData, err := os.ReadFile(target + ".bak-20261201T130000Z")
	if err != nil || string(bakData) != "old-rule\n" {
		t.Fatalf("backup = (%q, %v)", string(bakData), err)
	}
}

func TestNormalizeLFHash(t *testing.T) {
	a := SHA256Hex([]byte("line1\r\nline2\r\n"))
	b := SHA256Hex([]byte("line1\nline2\n"))
	if a != b {
		t.Fatalf("CRLF and LF hashes differ: %s vs %s", a, b)
	}
}

func TestBackupDirAndRetention(t *testing.T) {
	repoDir := t.TempDir()
	backupDir := t.TempDir()
	target := filepath.Join(repoDir, "AGENTS.md")
	if err := os.WriteFile(target, []byte("v0\n"), 0o644); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	for i := 1; i <= 4; i++ {
		ts := base.Add(time.Duration(i) * time.Second)
		if err := WriteAtomic(target, []byte(fmt.Sprintf("v%d\n", i)), 0o644, WriteOptions{
			Backup:     true,
			BackupDir:  backupDir,
			MaxBackups: 2,
			Now:        func() time.Time { return ts },
		}); err != nil {
			t.Fatalf("WriteAtomic %d: %v", i, err)
		}
	}

	adjacent, err := filepath.Glob(target + ".bak-*")
	if err != nil {
		t.Fatalf("glob adjacent: %v", err)
	}
	if len(adjacent) != 0 {
		t.Fatalf("expected 0 adjacent backups in repoDir, got %v", adjacent)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("ReadDir backupDir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 retained backups in %s, got %d", backupDir, len(entries))
	}
	var contents []string
	for _, e := range entries {
		p := filepath.Join(backupDir, e.Name())
		if !strings.Contains(e.Name(), "-AGENTS.md.bak-") {
			t.Fatalf("unexpected backup filename %q", e.Name())
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("backup %s perm = %v (err=%v), want 0600", p, info.Mode().Perm(), err)
			}
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read backup %s: %v", p, err)
		}
		contents = append(contents, string(raw))
	}
	slices.Sort(contents)
	if !slices.Equal(contents, []string{"v2\n", "v3\n"}) {
		t.Fatalf("retained backup contents = %v, want [v2\\n v3\\n]", contents)
	}
}

func TestRenameWithBackoff(t *testing.T) {
	var slept []time.Duration
	attempts := 0
	err := renameWithBackoff("src", "dst", "windows", func(string, string) error {
		attempts++
		if attempts <= 2 {
			return errors.New("The process cannot access the file because it is being used by another process (sharing violation)")
		}
		return nil
	}, func(d time.Duration) {
		slept = append(slept, d)
	})
	if err != nil {
		t.Fatalf("expected transient Windows sharing violation to succeed after retries, got %v", err)
	}
	if attempts != 3 || !slices.Equal(slept, []time.Duration{20 * time.Millisecond, 60 * time.Millisecond}) {
		t.Fatalf("attempts=%d slept=%v, want 3 attempts and [20ms 60ms]", attempts, slept)
	}

	// Negative control: non-windows does not retry transient error.
	attempts = 0
	err = renameWithBackoff("src", "dst", "darwin", func(string, string) error {
		attempts++
		return os.ErrPermission
	}, func(time.Duration) {
		t.Fatal("unexpected sleep on darwin")
	})
	if !errors.Is(err, os.ErrPermission) || attempts != 1 {
		t.Fatalf("darwin err=%v attempts=%d, want ErrPermission after 1 attempt", err, attempts)
	}

	// Non-transient error stops immediately on Windows too.
	attempts = 0
	err = renameWithBackoff("src", "dst", "windows", func(string, string) error {
		attempts++
		return os.ErrNotExist
	}, func(time.Duration) {
		t.Fatal("unexpected sleep on ErrNotExist")
	})
	if !errors.Is(err, os.ErrNotExist) || attempts != 1 {
		t.Fatalf("non-transient windows err=%v attempts=%d, want ErrNotExist after 1 attempt", err, attempts)
	}
}

func TestExportedRenameWithBackoffFileAndDir(t *testing.T) {
	dir := t.TempDir()

	// File rename.
	srcFile := filepath.Join(dir, "src.txt")
	dstFile := filepath.Join(dir, "dst.txt")
	if err := os.WriteFile(srcFile, []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("seed src file: %v", err)
	}
	if err := RenameWithBackoff(srcFile, dstFile); err != nil {
		t.Fatalf("RenameWithBackoff file: %v", err)
	}
	if _, err := os.Stat(srcFile); !os.IsNotExist(err) {
		t.Fatalf("expected src file removed, stat err=%v", err)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || string(got) != "hello\n" {
		t.Fatalf("dst file = (%q, %v), want hello\\n", string(got), err)
	}

	// Directory rename.
	srcDir := filepath.Join(dir, "src-dir")
	dstDir := filepath.Join(dir, "dst-dir")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "nested.txt"), []byte("nested\n"), 0o644); err != nil {
		t.Fatalf("seed nested file: %v", err)
	}
	if err := RenameWithBackoff(srcDir, dstDir); err != nil {
		t.Fatalf("RenameWithBackoff dir: %v", err)
	}
	if _, err := os.Stat(srcDir); !os.IsNotExist(err) {
		t.Fatalf("expected src dir removed, stat err=%v", err)
	}
	nested, err := os.ReadFile(filepath.Join(dstDir, "nested.txt"))
	if err != nil || string(nested) != "nested\n" {
		t.Fatalf("dst nested file = (%q, %v), want nested\\n", string(nested), err)
	}
}
