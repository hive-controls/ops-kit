// Package paths resolves cross-OS configuration, data, ledger, and database paths
// consistently across macOS, Linux, and Windows without relying on $HOME on Windows.
package paths

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// AppDirName is the name of the config and data directories under their platform base (APPDATA, LOCALAPPDATA,
// XDG_CONFIG_HOME, XDG_DATA_HOME).
const AppDirName = "ops-kit"

// Resolver resolves ops-kit paths with injectable OS, home directory, and env lookup
// so cross-OS tests run deterministically without mutating process environment.
type Resolver struct {
	GOOS      string
	HomeDir   func() (string, error)
	LookupEnv func(string) (string, bool)
}

// Default returns a Resolver bound to the live operating system and process environment.
func Default() Resolver {
	return Resolver{
		GOOS:      runtime.GOOS,
		HomeDir:   os.UserHomeDir,
		LookupEnv: os.LookupEnv,
	}
}

func (r Resolver) env(key string) string {
	if r.LookupEnv == nil {
		return ""
	}
	v, ok := r.LookupEnv(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

// Home returns the resolved user home directory without consulting $HOME directly on Windows.
func (r Resolver) Home() (string, error) {
	fn := r.HomeDir
	if fn == nil {
		fn = os.UserHomeDir
	}
	h, err := fn()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	if strings.TrimSpace(h) == "" {
		return "", fmt.Errorf("resolve user home dir: empty path")
	}
	return h, nil
}

// ExpandHome expands a leading ~ or ~/ (or ~\) using r.Home().
func (r Resolver) ExpandHome(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := r.Home()
		if err != nil {
			return "", err
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, filepath.FromSlash(strings.ReplaceAll(p[2:], `\`, `/`))), nil
	}
	return p, nil
}

func (r Resolver) joinOS(parts ...string) string {
	if r.GOOS == "windows" {
		cleaned := make([]string, 0, len(parts))
		for i, p := range parts {
			s := strings.ReplaceAll(p, `/`, `\`)
			if i == 0 {
				if strings.HasPrefix(s, `\\`) {
					rest := strings.TrimLeft(s[2:], `\`)
					for strings.Contains(rest, `\\`) {
						rest = strings.ReplaceAll(rest, `\\`, `\`)
					}
					s = `\\` + strings.TrimRight(rest, `\`)
				} else {
					for strings.Contains(s, `\\`) {
						s = strings.ReplaceAll(s, `\\`, `\`)
					}
					s = strings.TrimRight(s, `\`)
				}
			} else {
				for strings.Contains(s, `\\`) {
					s = strings.ReplaceAll(s, `\\`, `\`)
				}
				s = strings.Trim(s, `\`)
			}
			if s != "" {
				cleaned = append(cleaned, s)
			}
		}
		return strings.Join(cleaned, `\`)
	}
	return filepath.Join(parts...)
}

// ConfigDir returns the machine-global ops-kit configuration directory.
// Precedence: OPSKIT_CONFIG_DIR > Windows %APPDATA%\ops-kit > Unix $XDG_CONFIG_HOME/ops-kit > ~/.config/ops-kit.
func (r Resolver) ConfigDir() (string, error) {
	if override := r.env("OPSKIT_CONFIG_DIR"); override != "" {
		return r.joinOS(override), nil
	}
	if r.GOOS == "windows" {
		if appData := r.env("APPDATA"); appData != "" {
			return r.joinOS(appData, AppDirName), nil
		}
		home, err := r.Home()
		if err != nil {
			return "", err
		}
		return r.joinOS(home, "AppData", "Roaming", AppDirName), nil
	}
	if xdg := r.env("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, AppDirName), nil
	}
	home, err := r.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", AppDirName), nil
}

// DataDir returns the machine-local ops-kit mutable data directory (machine kit.lock, SQLite DBs).
// Precedence: OPSKIT_DATA_DIR > Windows %LOCALAPPDATA%\ops-kit > Unix $XDG_DATA_HOME/ops-kit > ~/.local/share/ops-kit.
func (r Resolver) DataDir() (string, error) {
	if override := r.env("OPSKIT_DATA_DIR"); override != "" {
		return r.joinOS(override), nil
	}
	if r.GOOS == "windows" {
		if localAppData := r.env("LOCALAPPDATA"); localAppData != "" {
			return r.joinOS(localAppData, AppDirName), nil
		}
		home, err := r.Home()
		if err != nil {
			return "", err
		}
		return r.joinOS(home, "AppData", "Local", AppDirName), nil
	}
	if xdg := r.env("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, AppDirName), nil
	}
	home, err := r.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", AppDirName), nil
}

// ProfilePath returns <config-dir>/profile.yaml.
func (r Resolver) ProfilePath() (string, error) {
	dir, err := r.ConfigDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "profile.yaml"), nil
}

// EquipPath returns <config-dir>/equip.yaml.
func (r Resolver) EquipPath() (string, error) {
	dir, err := r.ConfigDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "equip.yaml"), nil
}

// FleetIndexConfigPath returns <config-dir>/fleet-index.yaml.
func (r Resolver) FleetIndexConfigPath() (string, error) {
	dir, err := r.ConfigDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "fleet-index.yaml"), nil
}

// ProvidersConfigPath returns <config-dir>/providers.yaml.
func (r Resolver) ProvidersConfigPath() (string, error) {
	dir, err := r.ConfigDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "providers.yaml"), nil
}

// FleetIndexCachePath returns <data-dir>/fleet-index.json.
func (r Resolver) FleetIndexCachePath() (string, error) {
	dir, err := r.DataDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "fleet-index.json"), nil
}

// MachineLockPath returns <data-dir>/kit.lock.
func (r Resolver) MachineLockPath() (string, error) {
	dir, err := r.DataDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "kit.lock"), nil
}

// RepoLockPath returns <repoRoot>/.opskit/kit.lock.
func (r Resolver) RepoLockPath(repoRoot string) string {
	return r.joinOS(repoRoot, ".opskit", "kit.lock")
}

// MemoryDBPath returns <data-dir>/memory.db.
func (r Resolver) MemoryDBPath() (string, error) {
	dir, err := r.DataDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "memory.db"), nil
}

// MessagesDBPath returns <data-dir>/messages.db.
func (r Resolver) MessagesDBPath() (string, error) {
	dir, err := r.DataDir()
	if err != nil {
		return "", err
	}
	return r.joinOS(dir, "messages.db"), nil
}

// NormalizeLockKey converts an arbitrary slash or backslash relative path into a clean
// forward-slash lock ledger key so repo kit.lock entries are OS-independent.
func NormalizeLockKey(raw string) string {
	slashed := strings.ReplaceAll(strings.TrimSpace(raw), `\`, `/`)
	cleaned := path.Clean(slashed)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." {
		return ""
	}
	return cleaned
}
