package approvals

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// maxRequestFileBytes caps a request file. A request holds at most a 1,024-byte command and the call's paths.
const maxRequestFileBytes = 256 << 10

// openRegular opens path for reading only when it is a regular file of at most max bytes (max < 0: any size). A
// FIFO, a device, a directory or a link is refused before it is opened, so a read never blocks on one; the file is
// opened without blocking where the system has that (openNonBlock) and checked again once open, so one swapped in
// between is refused too. A missing file returns (nil, false, nil). Errors name the file by its name only.
func openRegular(path string, max int64) (*os.File, bool, error) {
	name := filepath.Base(path)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("%s cannot be read: %w", name, cause(err))
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%s is not a regular file", name)
	}
	if max >= 0 && info.Size() > max {
		return nil, true, fmt.Errorf("%s is larger than %d bytes", name, max)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openNonBlock, 0)
	if err != nil {
		return nil, true, fmt.Errorf("%s cannot be read: %w", name, cause(err))
	}
	got, err := f.Stat()
	if err != nil || !got.Mode().IsRegular() || !os.SameFile(info, got) {
		_ = f.Close()
		return nil, true, fmt.Errorf("%s changed while it was opened", name)
	}
	return f, true, nil
}

// readRegular reads a whole regular file of at most max bytes (openRegular) and its LF-normalized SHA-256, the
// digest atomicfile's compare-and-swap checks.
func readRegular(path string, max int64) (data []byte, sha string, exists bool, err error) {
	f, exists, err := openRegular(path, max)
	if f == nil {
		return nil, "", exists, err
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, "", true, fmt.Errorf("%s cannot be read: %w", filepath.Base(path), cause(err))
	}
	if int64(len(data)) > max {
		return nil, "", true, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), max)
	}
	return data, atomicfile.SHA256Hex(data), true, nil
}

// cause is an error without the path an os error carries, so a refusal line names no absolute path.
func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
