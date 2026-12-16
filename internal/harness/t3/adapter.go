// Package t3 implements detection and wake readiness for T3 Code without
// mutating T3's own userdata/settings.json.
package t3

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness"
)

const adapterName = "t3"

var _ harness.HarnessAdapter = (*Adapter)(nil)

// Adapter provides detection and wake-readiness metadata for T3 Code.
// It intentionally performs zero config file mutations.
type Adapter struct {
	LookPath func(string) (string, error)
}

// New constructs a T3 Code HarnessAdapter with default binary lookup.
func New() *Adapter {
	return &Adapter{LookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares that T3 delegates rules/skills/MCPs to underlying provider CLIs.
func (a *Adapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    false,
		Skills:   false,
		MCP:      false,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

// Surfaces returns empty surfaces because T3 delegates file projection to provider CLIs.
func (a *Adapter) Surfaces(_ harness.Target) harness.HarnessSurfaces {
	return harness.HarnessSurfaces{}
}

// Detect probes T3CODE_THREAD_ID, ~/.t3, ~/.t3/bin/t3 (including Windows .cmd/.exe), and PATH.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	goos := target.Paths.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	lookupEnv := target.Paths.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	lookPath := a.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	home, err := harness.ResolveHome(target)
	if err != nil {
		home = ""
	}

	var res harness.DetectResult
	var reasons []string

	if tid, ok := lookupEnv("T3CODE_THREAD_ID"); ok && strings.TrimSpace(tid) != "" {
		res.Installed = true
		reasons = append(reasons, "T3CODE_THREAD_ID set")
	}

	if home != "" {
		t3Dir := filepath.Join(home, ".t3")
		if isDir(t3Dir) {
			res.ConfigPath = t3Dir
			res.Installed = true
			reasons = append(reasons, "~/.t3 directory present")
		}
	}

	if bin := findT3Binary(home, goos, lookupEnv, lookPath); bin != "" {
		res.BinaryPath = bin
		res.Installed = true
		reasons = append(reasons, "t3 binary found")
	}

	if len(reasons) == 0 {
		res.Reason = "t3 binary, ~/.t3 directory, and T3CODE_THREAD_ID not found"
	} else {
		res.Reason = strings.Join(reasons, "; ")
	}
	return res
}

// Plan returns no file changes because T3 delegates configuration to provider CLIs.
func (a *Adapter) Plan(_ context.Context, _ harness.IRBundle, _ harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}

// Apply is a no-op because T3 never mutates ~/.t3/userdata/settings.json.
func (a *Adapter) Apply(_ context.Context, _ harness.PlannedChange) error {
	return nil
}

// Prune returns no prune operations because T3 owns no projected files.
func (a *Adapter) Prune(_ context.Context, _ []harness.PruneTarget, _ harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}

func findT3Binary(home, goos string, lookupEnv func(string) (string, bool), lookPath func(string) (string, error)) string {
	candidates := []string{"t3"}
	if goos == "windows" {
		candidates = []string{"t3.cmd", "t3.exe", "t3"}
	}

	var binDirs []string
	if strings.TrimSpace(home) != "" {
		binDirs = append(binDirs, filepath.Join(home, ".t3", "bin"))
	}
	if goos == "windows" && lookupEnv != nil {
		if userProfile, ok := lookupEnv("USERPROFILE"); ok && strings.TrimSpace(userProfile) != "" {
			upDir := filepath.Join(strings.TrimSpace(userProfile), ".t3", "bin")
			if len(binDirs) == 0 || upDir != binDirs[0] {
				binDirs = append(binDirs, upDir)
			}
		}
	}

	for _, dir := range binDirs {
		for _, name := range candidates {
			p := filepath.Join(dir, name)
			if isRegularFile(p) {
				return p
			}
		}
	}

	if lookPath != nil {
		if bin, err := lookPath("t3"); err == nil && strings.TrimSpace(bin) != "" {
			return bin
		}
	}
	return ""
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
