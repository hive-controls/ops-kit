// Package atomicfile provides crash-safe atomic file writes and deletes with LF-normalized
// SHA-256 snapshots, compare-and-swap (CAS) conflict detection, and 0600 backups.
package atomicfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const DefaultMaxBackups = 5

var windowsRenameBackoffs = []time.Duration{
	20 * time.Millisecond,
	60 * time.Millisecond,
	150 * time.Millisecond,
}

// ErrConcurrentModification is returned when a target file changed on disk between
// snapshot read and WriteAtomic/RemoveAtomic commit.
var ErrConcurrentModification = errors.New("concurrent modification detected on target file")

// Snapshot records the observed state of a file at read time.
type Snapshot struct {
	Path   string
	Exists bool
	Bytes  []byte
	SHA256 string
	Mode   os.FileMode
}

// WriteOptions controls CAS validation and backup behavior for WriteAtomic and RemoveAtomic.
type WriteOptions struct {
	CheckCAS       bool
	ExpectedSHA256 string
	Backup         bool
	BackupDir      string // optional centralized backup directory (e.g. <data-dir>/backups)
	MaxBackups     int    // optional retention cap per target file when BackupDir is set
	Now            func() time.Time
	// NoFollow writes to the name itself: a symbolic link (or any entry that is not a regular file) there is
	// replaced by the rename, never followed, and for CAS it counts as a file whose bytes are unknown. The rename
	// also replaces a hard link's name without touching the other names' bytes. WriteAtomic only.
	NoFollow bool
}

// NormalizeLF converts CRLF line endings to LF for deterministic cross-OS hashing.
func NormalizeLF(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// SHA256Hex returns the lowercase hex SHA-256 digest of LF-normalized bytes.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(NormalizeLF(data))
	return hex.EncodeToString(sum[:])
}

// ReadSnapshot reads path and returns its bytes, mode, and LF-normalized SHA-256.
// A missing file returns Exists=false and nil error.
func ReadSnapshot(path string) (Snapshot, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{Path: path, Exists: false}, nil
		}
		return Snapshot{}, fmt.Errorf("stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read %s: %w", path, err)
	}
	return Snapshot{
		Path:   path,
		Exists: true,
		Bytes:  data,
		SHA256: SHA256Hex(data),
		Mode:   info.Mode().Perm(),
	}, nil
}

// readSnapshotNoFollow is ReadSnapshot of the name itself: an entry there that is not a regular file exists, with
// no bytes and no digest, and is never read through.
func readSnapshotNoFollow(path string) (Snapshot, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{Path: path}, nil
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("lstat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return Snapshot{Path: path, Exists: true}, nil
	}
	return ReadSnapshot(path)
}

// ResolveWriteTarget names the file WriteAtomic (without NoFollow) and RemoveAtomic change for path:
// when path itself is a symbolic link, the file it leads to (every link resolved); otherwise path.
// It fails for a link that leads nowhere, and then nothing is written. The public-repository guard
// (internal/syncer, publicGuard.locate) judges the file this function names: the writer and the
// guard must keep using this one function.
func ResolveWriteTarget(path string) (string, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("resolve symlink %s: %w", path, err)
		}
		return resolved, nil
	}
	return path, nil
}

func verifyCAS(target string, current Snapshot, opts WriteOptions) error {
	if !opts.CheckCAS {
		return nil
	}
	if opts.ExpectedSHA256 == "" {
		if current.Exists {
			return fmt.Errorf("%w: %s now exists", ErrConcurrentModification, target)
		}
		return nil
	}
	if !current.Exists || current.SHA256 != opts.ExpectedSHA256 {
		return fmt.Errorf("%w: %s expected %s", ErrConcurrentModification, target, opts.ExpectedSHA256)
	}
	return nil
}

func backupPrefix(target, backupDir string) string {
	if strings.TrimSpace(backupDir) == "" {
		return filepath.Base(target) + ".bak-"
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		absTarget = target
	}
	pathTag := SHA256Hex([]byte(filepath.ToSlash(absTarget)))[:8]
	return fmt.Sprintf("%s-%s.bak-", pathTag, filepath.Base(target))
}

func uniqueBackupPathInDir(dir, prefix string, ts time.Time) string {
	base := filepath.Join(dir, prefix+ts.UTC().Format("20060102T150405Z"))
	if _, err := os.Lstat(base); errors.Is(err, os.ErrNotExist) {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s.%d", base, i)
		if _, err := os.Lstat(cand); errors.Is(err, os.ErrNotExist) {
			return cand
		}
	}
}

func pruneOldBackups(dir, prefix string, maxBackups int) {
	if maxBackups <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var matching []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			matching = append(matching, filepath.Join(dir, e.Name()))
		}
	}
	if len(matching) <= maxBackups {
		return
	}
	sort.Strings(matching)
	for _, p := range matching[:len(matching)-maxBackups] {
		_ = os.Remove(p)
	}
}

func writeBackupIfNeeded(target string, current Snapshot, opts WriteOptions) error {
	if !opts.Backup || !current.Exists || len(current.Bytes) == 0 {
		return nil
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	dir := filepath.Dir(target)
	if strings.TrimSpace(opts.BackupDir) != "" {
		dir = filepath.Clean(opts.BackupDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir backup dir %s: %w", dir, err)
		}
	}
	prefix := backupPrefix(target, opts.BackupDir)
	backupPath := uniqueBackupPathInDir(dir, prefix, nowFn())
	if err := writeTempRename(backupPath, current.Bytes, 0o600); err != nil {
		return fmt.Errorf("write backup %s: %w", backupPath, err)
	}
	pruneOldBackups(dir, prefix, opts.MaxBackups)
	return nil
}

// WriteAtomic writes data to path via a same-directory temp file + fsync + rename.
// If target is a symlink, it resolves the symlink target so existing symlinks aren't broken;
// it never creates symlinks itself.
func WriteAtomic(path string, data []byte, perm os.FileMode, opts WriteOptions) error {
	target := path
	var current Snapshot
	var err error
	if opts.NoFollow {
		current, err = readSnapshotNoFollow(path)
	} else {
		if target, err = ResolveWriteTarget(path); err != nil {
			return err
		}
		current, err = ReadSnapshot(target)
	}
	if err != nil {
		return err
	}
	if err := verifyCAS(target, current, opts); err != nil {
		return err
	}

	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	if err := writeBackupIfNeeded(target, current, opts); err != nil {
		return err
	}

	if perm == 0 {
		if current.Exists && current.Mode != 0 {
			perm = current.Mode
		} else {
			perm = 0o644
		}
	}

	return writeTempRename(target, data, perm)
}

// RemoveAtomic deletes path after verifying CAS expectations and optionally backing up
// non-empty existing content with 0600 permissions.
func RemoveAtomic(path string, opts WriteOptions) error {
	target, err := ResolveWriteTarget(path)
	if err != nil {
		return err
	}
	current, err := ReadSnapshot(target)
	if err != nil {
		return err
	}
	if !current.Exists && !opts.CheckCAS {
		return nil
	}
	if err := verifyCAS(target, current, opts); err != nil {
		return err
	}
	if !current.Exists {
		return nil
	}
	if err := writeBackupIfNeeded(target, current, opts); err != nil {
		return err
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", target, err)
	}
	return nil
}

func writeTempRename(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".opskit-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s: %w", tmpName, err)
	}
	if err := RenameWithBackoff(tmpName, target); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, target, err)
	}
	cleanup = false
	return nil
}

// RenameWithBackoff renames oldpath to newpath, retrying transient Windows sharing/access
// errors with bounded backoff.
func RenameWithBackoff(oldpath, newpath string) error {
	return renameWithBackoff(oldpath, newpath, runtime.GOOS, os.Rename, time.Sleep)
}

func renameWithBackoff(src, dst, goos string, renameFn func(string, string) error, sleepFn func(time.Duration)) error {
	err := renameFn(src, dst)
	if err == nil || goos != "windows" {
		return err
	}
	for _, wait := range windowsRenameBackoffs {
		if !isTransientWindowsRenameError(err) {
			return err
		}
		if sleepFn != nil {
			sleepFn(wait)
		}
		err = renameFn(src, dst)
		if err == nil {
			return nil
		}
	}
	return err
}

func isTransientWindowsRenameError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sharing violation") ||
		strings.Contains(msg, "used by another process") ||
		strings.Contains(msg, "access is denied")
}
