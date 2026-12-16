// Package envclean sanitizes child-process environment variables by stripping
// sensitive control-plane and credential keys before spawning repository hooks or commands.
package envclean

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// Sanitize returns a copy of base with sensitive ops-kit, BWS, Claude-ops,
// and extraStripKeys environment variables removed using the host OS's case rules.
func Sanitize(base []string, extraStripKeys []string) []string {
	return SanitizeForOS(runtime.GOOS, base, extraStripKeys)
}

// SanitizeForOS returns a copy of base with BWS_ACCESS_TOKEN, OPSKIT_COCKPIT_*,
// CLAUDE_OPS_*, and extraStripKeys removed. When goos is "windows", key matching
// is case-insensitive.
func SanitizeForOS(goos string, base []string, extraStripKeys []string) []string {
	caseInsensitive := strings.EqualFold(strings.TrimSpace(goos), "windows")
	stripExact := map[string]bool{
		"BWS_ACCESS_TOKEN": true,
	}
	for _, k := range extraStripKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if caseInsensitive {
			stripExact[strings.ToUpper(trimmed)] = true
		} else {
			stripExact[trimmed] = true
		}
	}

	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.HasPrefix(upper, "OPSKIT_COCKPIT_") || strings.HasPrefix(upper, "CLAUDE_OPS_") {
			continue
		}
		if caseInsensitive {
			if stripExact[upper] {
				continue
			}
		} else if stripExact[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// EquipSecretKeys reads secret key names ONLY (never secret references or values)
// from equipPath when present, returning sorted unique key names.
// Returns (nil, nil) only when equipPath is empty/whitespace or does not exist.
// Fails closed on symlinked paths, read errors, or invalid equip.yaml.
func EquipSecretKeys(equipPath string) ([]string, error) {
	cleaned := strings.TrimSpace(equipPath)
	if cleaned == "" {
		return nil, nil
	}
	if err := paths.RejectSymlinks(filepath.Dir(cleaned), cleaned); err != nil {
		return nil, fmt.Errorf("load equip.yaml: %w", err)
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", cleaned, err)
	}
	eq, err := formats.LoadEquipYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", cleaned, err)
	}
	if len(eq.Secrets) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(eq.Secrets))
	keys := make([]string, 0, len(eq.Secrets))
	for k := range eq.Secrets {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		keys = append(keys, trimmed)
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys)
	return keys, nil
}
