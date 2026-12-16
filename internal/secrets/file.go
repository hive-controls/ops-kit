package secrets

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const maxSecretFileBytes = 1 << 20

// FileResolver resolves `file:<path>#<key>` references from an owner-only (0600) env file.
type FileResolver struct {
	HomeDir func() (string, error)
	GOOS    string
}

// NewFileResolver constructs a FileResolver using the current OS and home directory.
func NewFileResolver() *FileResolver {
	return &FileResolver{
		HomeDir: os.UserHomeDir,
		GOOS:    runtime.GOOS,
	}
}

func (f *FileResolver) Scheme() string { return "file" }

func parseFileRef(ref string) (string, string, error) {
	rest, ok := strings.CutPrefix(ref, "file:")
	if !ok {
		return "", "", fmt.Errorf("malformed file reference")
	}
	rawPath, key, hasHash := strings.Cut(rest, "#")
	rawPath = strings.TrimSpace(rawPath)
	key = strings.TrimSpace(key)
	if !hasHash || rawPath == "" || key == "" {
		return "", "", fmt.Errorf("malformed file reference (expected file:<path>#<KEY>)")
	}
	if strings.ContainsAny(key, "\r\n\t =") {
		return "", "", fmt.Errorf("invalid secret key name in file reference")
	}
	return rawPath, key, nil
}

func (f *FileResolver) expandPath(rawPath string) (string, error) {
	if rawPath == "~" || strings.HasPrefix(rawPath, "~/") || strings.HasPrefix(rawPath, `~\`) {
		homeFn := f.HomeDir
		if homeFn == nil {
			homeFn = os.UserHomeDir
		}
		home, err := homeFn()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("cannot resolve home directory for ~ expansion")
		}
		suffix := strings.TrimPrefix(rawPath, "~")
		suffix = strings.TrimLeft(suffix, `/\`)
		if suffix == "" {
			return filepath.Clean(home), nil
		}
		return filepath.Join(home, suffix), nil
	}
	return filepath.Abs(rawPath)
}

func (f *FileResolver) Check(ctx context.Context, name, ref string) CheckResult {
	if _, err := f.Resolve(ctx, ref); err != nil {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: err.Error(),
			Hint:   fmt.Sprintf("ensure the 0600 secret file exists with %s defined or switch to env.%s", name, name),
		}
	}
	return CheckResult{
		Name:  name,
		Ref:   ref,
		State: StateMet,
	}
}

func (f *FileResolver) Resolve(_ context.Context, ref string) (string, error) {
	rawPath, key, err := parseFileRef(ref)
	if err != nil {
		return "", err
	}
	resolvedPath, err := f.expandPath(rawPath)
	if err != nil {
		return "", err
	}

	info, err := os.Lstat(resolvedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("secret file %s does not exist", resolvedPath)
		}
		return "", fmt.Errorf("stat secret file %s: %w", resolvedPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink secret file %s", resolvedPath)
	}
	if info.IsDir() {
		return "", fmt.Errorf("secret file %s is a directory", resolvedPath)
	}

	goos := f.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret file %s has permissive mode %04o; run chmod 0600", resolvedPath, info.Mode().Perm())
	}

	fh, err := os.Open(resolvedPath)
	if err != nil {
		return "", fmt.Errorf("open secret file %s: %w", resolvedPath, err)
	}
	defer fh.Close()

	data, err := io.ReadAll(io.LimitReader(fh, maxSecretFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read secret file %s: %w", resolvedPath, err)
	}
	if len(data) > maxSecretFileBytes {
		return "", fmt.Errorf("secret file %s exceeds 1MB limit", resolvedPath)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) != key {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if val == "" {
			return "", fmt.Errorf("key %q in %s is empty", key, resolvedPath)
		}
		return val, nil
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan secret file %s: %w", resolvedPath, err)
	}
	return "", fmt.Errorf("key %q not found in %s", key, resolvedPath)
}
