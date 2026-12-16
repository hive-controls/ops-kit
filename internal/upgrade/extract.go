package upgrade

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// DefaultMaxBinaryBytes caps extracted binary size (128 MiB) to defeat archive bombs.
const DefaultMaxBinaryBytes int64 = 128 * 1024 * 1024

// maxTarDecompressedBytes bounds the total decompressed tar stream (4x DefaultMaxBinaryBytes = 512 MiB).
const maxTarDecompressedBytes int64 = 512 << 20

var (
	// ErrUnsafeArchivePath indicates an archive entry attempted path traversal or absolute paths.
	ErrUnsafeArchivePath = errors.New("unsafe archive entry path")
	// ErrBinaryNotFound indicates the target binary was missing from the verified archive.
	ErrBinaryNotFound = errors.New("target binary not found in archive")
	// ErrBinaryTooLarge indicates the extracted binary exceeded the configured byte cap.
	ErrBinaryTooLarge = errors.New("extracted binary exceeds size cap")
	// ErrNonRegularBinary indicates the target binary entry was a symlink, hardlink, or directory.
	ErrNonRegularBinary = errors.New("refusing non-regular binary archive entry")
)

func expectedBinaryName(goos string) string {
	if strings.EqualFold(strings.TrimSpace(goos), "windows") {
		return "opskit.exe"
	}
	return "opskit"
}

// ExtractBinaryFromArchive extracts ONLY the single regular file matching opskit (or opskit.exe)
// into a newly created temp file inside stageDir, returning the staging file path.
// Callers are responsible for removing the staging file on failure or swapping it into place.
func ExtractBinaryFromArchive(archivePath, stageDir, goos string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBinaryBytes
	}
	targetName := expectedBinaryName(goos)
	lowerArchive := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lowerArchive, ".tar.gz") || strings.HasSuffix(lowerArchive, ".tgz"):
		return extractBinaryFromTarGz(archivePath, stageDir, targetName, maxBytes)
	case strings.HasSuffix(lowerArchive, ".zip"):
		return extractBinaryFromZip(archivePath, stageDir, targetName, maxBytes)
	default:
		return "", fmt.Errorf("unsupported archive format %q", filepath.Base(archivePath))
	}
}

func normalizeSafeArchiveEntry(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: NUL byte in %q", ErrUnsafeArchivePath, raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) || strings.Contains(raw, `\`) {
		return "", fmt.Errorf("%w: absolute or backslash path %q", ErrUnsafeArchivePath, raw)
	}
	if len(raw) >= 2 && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-qualified path %q", ErrUnsafeArchivePath, raw)
	}
	trimmed := strings.TrimPrefix(raw, "./")
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: traversal segment in %q", ErrUnsafeArchivePath, raw)
		}
	}
	return trimmed, nil
}

func writeLimitedStagingFile(stageDir string, r io.Reader, maxBytes int64) (string, error) {
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return "", fmt.Errorf("create staging dir %s: %w", stageDir, err)
	}
	tmp, err := os.CreateTemp(stageDir, ".opskit-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("create staging file in %s: %w", stageDir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	written, err := io.Copy(tmp, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("write staging binary: %w", err)
	}
	if written > maxBytes {
		return "", fmt.Errorf("%w: %d > %d bytes", ErrBinaryTooLarge, written, maxBytes)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", fmt.Errorf("chmod staging binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("sync staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staging binary: %w", err)
	}
	cleanup = false
	return tmpPath, nil
}

func extractBinaryFromTarGz(archivePath, stageDir, targetName string, maxBytes int64) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open archive %s: %w", archivePath, err)
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	streamCap := maxTarDecompressedBytes
	if maxBytes > DefaultMaxBinaryBytes && maxBytes <= (1<<60) {
		streamCap = maxBytes * 4
	}
	lr := &io.LimitedReader{R: gz, N: streamCap + 1}
	tr := tar.NewReader(lr)
	stagedPath := ""
	cleanupStaged := func() {
		if stagedPath != "" {
			_ = os.Remove(stagedPath)
			stagedPath = ""
		}
	}

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanupStaged()
			if lr.N <= 0 {
				return "", fmt.Errorf("%w: decompressed tar stream exceeds %d byte cap", ErrBinaryTooLarge, streamCap)
			}
			return "", fmt.Errorf("read tar entry: %w", err)
		}

		cleanName, normErr := normalizeSafeArchiveEntry(hdr.Name)
		if normErr != nil {
			cleanupStaged()
			return "", normErr
		}

		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink || hdr.Typeflag == tar.TypeDir || hdr.Typeflag != tar.TypeReg {
			if cleanName == targetName {
				cleanupStaged()
				return "", fmt.Errorf("%w: %q (typeflag=%d)", ErrNonRegularBinary, hdr.Name, hdr.Typeflag)
			}
			continue
		}

		if cleanName != targetName {
			continue
		}

		if stagedPath != "" {
			cleanupStaged()
			return "", fmt.Errorf("duplicate binary entry %q in archive", targetName)
		}
		if hdr.Size < 0 || hdr.Size > maxBytes {
			return "", fmt.Errorf("%w: declared size %d > %d bytes", ErrBinaryTooLarge, hdr.Size, maxBytes)
		}

		stagedPath, err = writeLimitedStagingFile(stageDir, tr, maxBytes)
		if err != nil {
			return "", err
		}
	}

	if lr.N <= 0 {
		cleanupStaged()
		return "", fmt.Errorf("%w: decompressed tar stream exceeds %d byte cap", ErrBinaryTooLarge, streamCap)
	}
	if stagedPath == "" {
		return "", fmt.Errorf("%w: %q", ErrBinaryNotFound, targetName)
	}
	return stagedPath, nil
}

func extractBinaryFromZip(archivePath, stageDir, targetName string, maxBytes int64) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open archive %s: %w", archivePath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat archive %s: %w", archivePath, err)
	}

	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return "", fmt.Errorf("open zip archive: %w", err)
	}

	stagedPath := ""
	cleanupStaged := func() {
		if stagedPath != "" {
			_ = os.Remove(stagedPath)
			stagedPath = ""
		}
	}

	for _, entry := range zr.File {
		cleanName, normErr := normalizeSafeArchiveEntry(entry.Name)
		if normErr != nil {
			cleanupStaged()
			return "", normErr
		}

		mode := entry.Mode()
		isRegular := !entry.FileInfo().IsDir() && mode&os.ModeSymlink == 0 && mode.IsRegular()
		if !isRegular {
			if cleanName == targetName {
				cleanupStaged()
				return "", fmt.Errorf("%w: %q (mode=%s)", ErrNonRegularBinary, entry.Name, mode)
			}
			continue
		}

		if cleanName != targetName {
			continue
		}

		if stagedPath != "" {
			cleanupStaged()
			return "", fmt.Errorf("duplicate binary entry %q in archive", targetName)
		}
		if entry.UncompressedSize64 > uint64(maxBytes) {
			return "", fmt.Errorf("%w: declared size %d > %d bytes", ErrBinaryTooLarge, entry.UncompressedSize64, maxBytes)
		}

		rc, err := entry.Open()
		if err != nil {
			return "", fmt.Errorf("open zip entry %q: %w", entry.Name, err)
		}
		stagedPath, err = writeLimitedStagingFile(stageDir, rc, maxBytes)
		_ = rc.Close()
		if err != nil {
			return "", err
		}
	}

	if stagedPath == "" {
		return "", fmt.Errorf("%w: %q", ErrBinaryNotFound, targetName)
	}
	return stagedPath, nil
}
