package upgrade

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// PackageManager identifies whether the running binary is managed by an external
// package manager that owns its installation lifecycle.
type PackageManager string

const (
	PkgMgrNone     PackageManager = ""
	PkgMgrHomebrew PackageManager = "homebrew"
	PkgMgrScoop    PackageManager = "scoop"
)

// ErrPackageManagerManaged is returned when self-overwrite is blocked because
// the executable was installed via Homebrew or Scoop.
var ErrPackageManagerManaged = errors.New("binary is managed by an external package manager")

// InstallLocation describes the active opskit binary path and whether an external
// package manager owns it.
type InstallLocation struct {
	UnresolvedPath string
	ResolvedPath   string
	TargetPath     string
	ManagedBy      PackageManager
	Advice         string
}

// LocationOptions allows unit tests to override path discovery hooks.
type LocationOptions struct {
	Args0        string
	LookPath     func(string) (string, error)
	Executable   func() (string, error)
	EvalSymlinks func(string) (string, error)
}

// InspectInstallLocation inspects both the unresolved invocation path (os.Args[0] / LookPath)
// and symlink-resolved os.Executable() to locate the target binary and detect Homebrew or Scoop.
func InspectInstallLocation(opts LocationOptions) (InstallLocation, error) {
	args0 := strings.TrimSpace(opts.Args0)
	if args0 == "" && len(os.Args) > 0 {
		args0 = strings.TrimSpace(os.Args[0])
	}
	lookPathFn := opts.LookPath
	if lookPathFn == nil {
		lookPathFn = exec.LookPath
	}
	exeFn := opts.Executable
	if exeFn == nil {
		exeFn = os.Executable
	}
	evalFn := opts.EvalSymlinks
	if evalFn == nil {
		evalFn = filepath.EvalSymlinks
	}

	var candidates []string
	unresolved := args0
	if args0 != "" {
		candidates = append(candidates, args0)
		if !strings.ContainsAny(args0, `/\`) {
			if lookedUp, err := lookPathFn(args0); err == nil && strings.TrimSpace(lookedUp) != "" {
				unresolved = lookedUp
				candidates = append(candidates, lookedUp)
				if resolvedLook, rerr := evalFn(lookedUp); rerr == nil && strings.TrimSpace(resolvedLook) != "" {
					candidates = append(candidates, resolvedLook)
				}
			}
		} else if resolvedArg, rerr := evalFn(args0); rerr == nil && strings.TrimSpace(resolvedArg) != "" {
			candidates = append(candidates, resolvedArg)
		}
	}

	exePath, exeErr := exeFn()
	if exeErr == nil && strings.TrimSpace(exePath) != "" {
		candidates = append(candidates, exePath)
	}

	resolved := ""
	if exeErr == nil && strings.TrimSpace(exePath) != "" {
		if evalPath, rerr := evalFn(exePath); rerr == nil && strings.TrimSpace(evalPath) != "" {
			resolved = evalPath
			candidates = append(candidates, evalPath)
		} else {
			resolved = exePath
		}
	}

	if unresolved == "" {
		unresolved = exePath
	}

	target := resolved
	if target == "" {
		target = exePath
	}
	if target == "" {
		target = unresolved
	}

	mgr, advice := DetectPackageManagerForPaths(candidates...)
	if target == "" && mgr == PkgMgrNone {
		if exeErr != nil {
			return InstallLocation{}, fmt.Errorf("resolve current executable path: %w", exeErr)
		}
		return InstallLocation{}, errors.New("resolve current executable path: empty path")
	}

	return InstallLocation{
		UnresolvedPath: unresolved,
		ResolvedPath:   resolved,
		TargetPath:     target,
		ManagedBy:      mgr,
		Advice:         advice,
	}, nil
}

// DetectPackageManagerForPaths checks normalized slash paths for Homebrew or Scoop markers.
func DetectPackageManagerForPaths(candidates ...string) (PackageManager, string) {
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		norm := strings.ToLower(strings.ReplaceAll(trimmed, `\`, `/`))
		if strings.Contains(norm, "/cellar/") || strings.Contains(norm, "/homebrew/") || strings.Contains(norm, "/linuxbrew/") || strings.Contains(norm, "/.linuxbrew/") {
			return PkgMgrHomebrew, "brew upgrade opskit"
		}
		if strings.Contains(norm, "/scoop/apps/") {
			return PkgMgrScoop, "scoop update opskit"
		}
	}
	return PkgMgrNone, ""
}
