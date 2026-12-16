package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/redact"
)

type canarySurface struct {
	label string
	path  string
}

// NewSecretCanaryCheck builds the credential hygiene canary check ("canary.secrets").
// It verifies that harness configuration files do not contain plaintext live credential
// prefixes or PEM private keys, and that repo .env files (excluding .env.example) are
// not group/world-accessible on Unix systems.
func NewSecretCanaryCheck(repoRoot, homeDir string) Check {
	return CheckFunc{
		CheckID: "canary.secrets",
		Fn: func(_ context.Context) CheckResult {
			var findings []string
			var permWarnings []string
			var chmodTargets []string
			hasLeak := false
			scanned := 0

			// (a) Scan harness config surfaces for plaintext credentials, JWTs, or PEM private keys.
			var configSurfaces []canarySurface
			if strings.TrimSpace(repoRoot) != "" {
				configSurfaces = append(configSurfaces,
					canarySurface{
						label: ".claude/settings.local.json",
						path:  filepath.Join(repoRoot, ".claude", "settings.local.json"),
					},
					canarySurface{
						label: ".mcp.json",
						path:  filepath.Join(repoRoot, ".mcp.json"),
					},
				)
			}
			if strings.TrimSpace(homeDir) != "" {
				configSurfaces = append(configSurfaces,
					canarySurface{label: "~/.claude.json", path: filepath.Join(homeDir, ".claude.json")},
					canarySurface{label: "~/.claude/settings.local.json", path: filepath.Join(homeDir, ".claude", "settings.local.json")},
					canarySurface{label: "~/.gemini/config/mcp_config.json", path: filepath.Join(homeDir, ".gemini", "config", "mcp_config.json")},
					canarySurface{label: "~/.gemini/settings.json", path: filepath.Join(homeDir, ".gemini", "settings.json")},
					canarySurface{label: "~/.codex/config.toml", path: filepath.Join(homeDir, ".codex", "config.toml")},
					canarySurface{label: "~/.config/opencode/opencode.jsonc", path: filepath.Join(homeDir, ".config", "opencode", "opencode.jsonc")},
					canarySurface{label: "~/.hermes/config.yaml", path: filepath.Join(homeDir, ".hermes", "config.yaml")},
					canarySurface{label: "~/.kimi-code/mcp.json", path: filepath.Join(homeDir, ".kimi-code", "mcp.json")},
					canarySurface{label: "~/.grok/config.toml", path: filepath.Join(homeDir, ".grok", "config.toml")},
				)
				if profileSurface, ok := hermesActiveProfileSurface(homeDir); ok {
					configSurfaces = append(configSurfaces, profileSurface)
				}
			}

			for _, surface := range configSurfaces {
				raw, err := os.ReadFile(surface.path)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					if errors.Is(err, os.ErrPermission) {
						permWarnings = append(permWarnings, fmt.Sprintf("%s: permission denied", surface.label))
						continue
					}
					findings = append(findings, fmt.Sprintf("%s: unable to read (%v)", surface.label, err))
					continue
				}
				scanned++
				leaks := scanHarnessConfigForSecrets(surface.label, string(raw))
				if len(leaks) > 0 {
					hasLeak = true
					findings = append(findings, leaks...)
				}
			}

			// (b) Check repo .env and .env.* (excluding .env.example) permissions on Unix.
			if strings.TrimSpace(repoRoot) != "" {
				envFiles, err := discoverRepoEnvFiles(repoRoot)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					findings = append(findings, fmt.Sprintf("repo .env scan failed: %v", err))
				}
				for _, envPath := range envFiles {
					info, err := os.Stat(envPath)
					if err != nil {
						if errors.Is(err, os.ErrNotExist) {
							continue
						}
						findings = append(findings, fmt.Sprintf("%s: stat failed (%v)", filepath.Base(envPath), err))
						continue
					}
					if info.IsDir() {
						continue
					}
					scanned++
					if runtime.GOOS != "windows" {
						perm := info.Mode().Perm()
						if perm&0o077 != 0 {
							base := filepath.Base(envPath)
							findings = append(findings, fmt.Sprintf("%s has group/world permissions %04o (expected 0600)", base, perm))
							chmodTargets = append(chmodTargets, base)
						}
					}
				}
			}

			details := map[string]any{
				"scanned_files": scanned,
				"finding_count": len(findings),
			}
			if len(permWarnings) > 0 {
				details["permission_warnings"] = permWarnings
			}
			if len(findings) > 0 {
				details["findings"] = findings
				var hints []string
				if hasLeak {
					hints = append(hints, "remove plaintext credentials from harness configs; use equip.yaml secret refs with opskit exec-env")
				}
				if len(chmodTargets) > 0 {
					hints = append(hints, fmt.Sprintf("run `chmod 600 %s` to restrict env file permissions", strings.Join(chmodTargets, " ")))
				}
				return CheckResult{
					ID:        "canary.secrets",
					Name:      "Credential Hygiene Canary",
					Status:    StatusFail,
					Mechanism: MechArmed,
					Message:   fmt.Sprintf("%d credential hygiene violation(s): %s", len(findings), findings[0]),
					Hint:      strings.Join(hints, "; "),
					Details:   details,
				}
			}
			if len(permWarnings) > 0 {
				return CheckResult{
					ID:        "canary.secrets",
					Name:      "Credential Hygiene Canary",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   fmt.Sprintf("%d config surface(s) unreadable due to permissions: %s", len(permWarnings), permWarnings[0]),
					Hint:      "check file permissions on unreadable harness config files",
					Details:   details,
				}
			}

			return CheckResult{
				ID:        "canary.secrets",
				Name:      "Credential Hygiene Canary",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   fmt.Sprintf("0 credential leaks or permission issues across %d scanned surface(s)", scanned),
				Details:   details,
			}
		},
	}
}

func discoverRepoEnvFiles(repoRoot string) ([]string, error) {
	entries, err := os.ReadDir(repoRoot)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == ".env" || (strings.HasPrefix(name, ".env.") && name != ".env.example") {
			out = append(out, filepath.Join(repoRoot, name))
		}
	}
	sort.Strings(out)
	return out, nil
}

func hermesActiveProfileSurface(homeDir string) (canarySurface, bool) {
	profile, cfgPath := hermes.ActiveProfileConfigPath(homeDir)
	if profile == "" || cfgPath == "" {
		return canarySurface{}, false
	}
	return canarySurface{
		label: fmt.Sprintf("~/.hermes/profiles/%s/config.yaml", profile),
		path:  cfgPath,
	}, true
}

// scanHarnessConfigForSecrets inspects config text line-by-line and emits strictly redacted
// findings (never echoing matched secret values or line content).
func scanHarnessConfigForSecrets(label, content string) []string {
	var findings []string
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, line := range lines {
		lineno := i + 1
		hasPrefix := false
		hasJWT := false
		hasPEM := false
		for _, m := range redact.ScanCredentials(line) {
			switch m.Kind {
			case redact.CredentialPrefix, redact.CredentialSKToken:
				hasPrefix = true
			case redact.CredentialJWT:
				hasJWT = true
			case redact.CredentialPrivateKey:
				hasPEM = true
			}
		}
		if hasPrefix {
			findings = append(findings, fmt.Sprintf("%s:%d: plaintext credential prefix detected (redacted)", label, lineno))
		}
		if hasJWT {
			findings = append(findings, fmt.Sprintf("%s:%d: plaintext JWT detected (redacted)", label, lineno))
		}
		if hasPEM {
			findings = append(findings, fmt.Sprintf("%s:%d: PEM private key header detected (redacted)", label, lineno))
		}
	}
	return findings
}
