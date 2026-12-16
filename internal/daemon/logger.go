package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hive-controls/ops-kit/internal/redact"
)

const defaultLogMaxBytes int64 = 5 << 20 // 5 MiB

// RotatingLogger writes DLP-redacted log lines with single-backup (.1) size-based rotation.
type RotatingLogger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

// NewRotatingLogger opens logPath (0600, append) and rotates to logPath+".1" once size exceeds
// maxBytes (defaulting to 5 MiB when maxBytes <= 0).
func NewRotatingLogger(logPath string, maxBytes int64) (*RotatingLogger, error) {
	if strings.TrimSpace(logPath) == "" {
		return nil, errors.New("logger: logPath must not be empty")
	}
	if maxBytes <= 0 {
		maxBytes = defaultLogMaxBytes
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(logPath), err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", logPath, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat log %s: %w", logPath, err)
	}
	return &RotatingLogger{
		path:     logPath,
		maxBytes: maxBytes,
		f:        f,
		size:     info.Size(),
	}, nil
}

// Log writes a single DLP-redacted line (appending a trailing newline if absent).
func (l *RotatingLogger) Log(line string) error {
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, err := l.Write([]byte(line))
	return err
}

// Printf formats and writes a DLP-redacted log line.
func (l *RotatingLogger) Printf(format string, args ...any) error {
	return l.Log(fmt.Sprintf(format, args...))
}

// Write implements io.Writer, running redact.DLP on input before rotating and writing.
func (l *RotatingLogger) Write(p []byte) (int, error) {
	redacted := redact.DLP(string(p))

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.f == nil {
		return 0, errors.New("logger: closed")
	}
	if l.size > 0 && l.size+int64(len(redacted)) > l.maxBytes {
		if err := l.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.WriteString(redacted)
	l.size += int64(n)
	if err != nil {
		return len(p), err
	}
	return len(p), nil
}

func (l *RotatingLogger) rotateLocked() error {
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		// Windows fallback when .1 is held open by another reader: truncate in place.
		tf, terr := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if terr != nil {
			return fmt.Errorf("rotate fallback truncate %s: %w (rename err: %v)", l.path, terr, err)
		}
		_ = tf.Close()
	}

	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("reopen log %s: %w", l.path, err)
	}
	l.f = f
	l.size = 0
	return nil
}

// Close closes the underlying log file.
func (l *RotatingLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
